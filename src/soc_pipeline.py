"""
SentinelAI - Unified SOC Pipeline

Supports baseline and advanced synthetic CloudTrail
datasets, optional AWS CloudTrail ingestion, advanced
IAM threat detection, and controlled investigation routing.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from src.agents.agentic_workflow import run_agentic_investigation
from src.agents.tenant_context import (
    TenantContext,
    TenantAuthorizationError,
    TenantSecurityReason,
)
from src.agents.tenant_evidence import (
    load_tenant_login_events,
    load_tenant_iam_events,
)
from src.agents.investigation_scope import (
    load_application_scope,
    scope_metadata,
    tenant_artifact_path,
    validate_investigation_scope,
)
from src.aws_config import AWSConfig, load_aws_config
from src.cloudtrail_ingestion import fetch_cloudtrail_events
from src.cloudtrail_parser import parse_cloudtrail_logs
from src.detector import detect_brute_force
from src.iam_parser import parse_iam_events
from src.iam_detector import detect_suspicious_iam_activity


PROJECT_ROOT = Path(__file__).resolve().parent.parent

SOC_RESULTS_PATH = (
    PROJECT_ROOT / "dashboard" / "soc_results.json"
)

AUDIT_LOG_PATH = (
    PROJECT_ROOT / "reports" / "investigation_audit.jsonl"
)

ADVANCED_IAM_LOG_PATH = (
    PROJECT_ROOT
    / "data"
    / "cloudtrail"
    / "iam"
    / "iam_advanced_events.json"
)


def normalize_iam_alert(alert: dict) -> dict:
    """Convert an advanced IAM finding into a SOC alert."""

    return {
        "alert_id": str(uuid4()),
        "alert_type": alert["alert_type"],
        "severity": alert["severity"].upper(),

        "event_name": alert.get("event_name"),
        "source_ip": alert.get("source_ip"),
        "detection_time": alert.get("timestamp"),

        "actor": alert.get("actor"),
        "actor_type": alert.get("actor_type"),
        "actor_arn": alert.get("actor_arn"),

        "target_user": alert.get("target_user"),
        "target_role": alert.get("target_role"),
        "target_group": alert.get("target_group"),

        "policy_arn": alert.get("policy_arn"),
        "policy_name": alert.get("policy_name"),
        "policy_version": alert.get("policy_version"),
        "set_as_default": alert.get("set_as_default"),

        "outcome": alert.get("outcome", "unknown"),
        "error_code": alert.get("error_code"),

        "reason": alert.get("reason"),
        "mitre_attack": alert.get("mitre_attack"),
        "recommended_action": alert.get(
            "recommended_action"
        ),

        "status": "needs_investigation",
    }


def manual_review(alert: dict, reason: str) -> dict:
    """Create a manual review result without executing tools."""

    return {
        "alert_id": alert["alert_id"],
        "status": "manual_review_required",
        "reason": reason,
        "selection": None,
        "tool_execution": None,
        "investigation_state": None,
    }


def investigate_alert(
    alert: dict,
    audit_file_path,
    *,
    data_source="synthetic",
    execution_mode: str = "legacy",
    tenant_context: TenantContext | None = None,
) -> dict:
    """Route supported alerts to controlled investigations."""

    context = validate_investigation_scope(execution_mode, tenant_context)
    if context is not None and data_source != "synthetic":
        raise TenantAuthorizationError(
            TenantSecurityReason.INVALID_TENANT_CONTEXT
        )

    if data_source != "synthetic":
        return manual_review(
            alert,
            "Automated investigation is disabled for "
            "non-synthetic evidence until secure live "
            "evidence binding is implemented.",
        )

    validate_investigation_scope(execution_mode, tenant_context, alert)
    scope_fields = scope_metadata(context) if context is not None else {}

    if alert["alert_type"] != "BRUTE_FORCE":
        return {
            **manual_review(
                alert,
                "No approved automated investigation "
                "tool is available for this alert type.",
            ),
            **scope_fields,
        }

    try:
        scope_kwargs = (
            {"execution_mode": "tenant", "tenant_context": context}
            if context is not None else {}
        )
        result = run_agentic_investigation(
            alert=alert,
            audit_file_path=audit_file_path,
            **scope_kwargs,
        )

        return {
            "alert_id": alert["alert_id"],
            "status": result["status"],
            **scope_fields,
            "selection": result.get("selection"),
            "tool_execution": result.get("tool_execution"),
            "investigation_state": result.get(
                "investigation_state"
            ),
        }

    except Exception as error:
        return {
            "alert_id": alert["alert_id"],
            "status": "failed",
            **scope_fields,
            "error_type": type(error).__name__,
            "selection": None,
            "tool_execution": None,
            "investigation_state": None,
        }


def build_summary(alerts: list, investigations: list) -> dict:
    """Calculate metrics from the current SOC run."""

    return {
        "total_alerts": len(alerts),

        "high_severity_alerts": sum(
            alert["severity"] == "HIGH"
            for alert in alerts
        ),

        "medium_severity_alerts": sum(
            alert["severity"] == "MEDIUM"
            for alert in alerts
        ),

        "completed_investigations": sum(
            result["status"] == "completed"
            for result in investigations
        ),

        "failed_investigations": sum(
            result["status"] == "failed"
            for result in investigations
        ),

        "no_tool_selected": sum(
            result["status"] == "no_tool_selected"
            for result in investigations
        ),

        "manual_review_required": sum(
            result["status"] == "manual_review_required"
            for result in investigations
        ),

        "audit_persistence_failures": sum(
            (
                (result.get("investigation_state") or {})
                .get("audit_persistence", {})
                .get("status") == "failed"
            )
            for result in investigations
        ),
    }


def build_iam_summary(events: list, alerts: list) -> dict:
    """Calculate IAM-specific security metrics."""

    operation_counts = {}
    finding_counts = {}

    outcome_counts = {
        "success": 0,
        "failure": 0,
        "unknown": 0,
    }

    for event in events:

        operation = event["event_name"]

        operation_counts[operation] = (
            operation_counts.get(operation, 0) + 1
        )

        outcome = event.get("outcome", "unknown")

        if outcome not in outcome_counts:
            outcome = "unknown"

        outcome_counts[outcome] += 1

    for alert in alerts:

        alert_type = alert["alert_type"]

        finding_counts[alert_type] = (
            finding_counts.get(alert_type, 0) + 1
        )

    return {
        "total_iam_events": len(events),
        "total_iam_alerts": len(alerts),

        "high_severity_alerts": sum(
            alert["severity"] == "HIGH"
            for alert in alerts
        ),

        "medium_severity_alerts": sum(
            alert["severity"] == "MEDIUM"
            for alert in alerts
        ),

        "operation_counts": operation_counts,
        "outcome_counts": outcome_counts,
        "finding_counts": finding_counts,
    }


def save_soc_results(results: dict, output_path) -> Path:
    """Write a structured SOC snapshot for the dashboard."""

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    temporary_path = path.with_suffix(".tmp")

    with temporary_path.open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(results, file, indent=4)

    temporary_path.replace(path)

    return path


def run_soc_pipeline(
    output_path=SOC_RESULTS_PATH,
    audit_file_path=AUDIT_LOG_PATH,
    *,
    config: AWSConfig | None = None,
    execution_mode: str = "legacy",
    tenant_context: TenantContext | None = None,
) -> dict:
    """Run detection, investigation, and SOC result export."""

    if config is None:
        config = load_aws_config()

    if not isinstance(config, AWSConfig):
        raise TypeError(
            "SOC pipeline requires a validated AWSConfig."
        )

    context = validate_investigation_scope(execution_mode, tenant_context)
    if context is not None:
        if config.aws_enabled or config.synthetic_dataset != "baseline":
            raise TenantAuthorizationError(
                TenantSecurityReason.INVALID_TENANT_CONTEXT
            )

        # Give each tenant its own snapshot and audit file even when callers
        # provide the same base destination. The base paths are trusted inputs.
        output_path = tenant_artifact_path(output_path, context)
        if audit_file_path is not None:
            audit_file_path = tenant_artifact_path(audit_file_path, context)

    run_id = str(uuid4())
    started_at = datetime.now(timezone.utc).isoformat()

    # Phase 1: Select and parse the configured data source.

    if context is not None:
        login_events = load_tenant_login_events(context)
        iam_events = load_tenant_iam_events(context)
        source_label = "Tenant-scoped synthetic AWS CloudTrail logs"
        source_metadata = {
            "mode": "synthetic",
            "synthetic_dataset": "tenant",
            "execution_mode": "tenant",
            **scope_metadata(context),
            "investigation_policy": "controlled_read_only",
        }

    elif config.aws_enabled:

        # Retrieve AWS records once and share them
        # between the login and IAM parsers.
        #
        # Never fall back to synthetic evidence.

        records = fetch_cloudtrail_events(config)

        if not isinstance(records, list):
            raise ValueError(
                "AWS ingestion must return a list of records."
            )

        login_events = parse_cloudtrail_logs(
            records=records,
        )

        iam_events = parse_iam_events(
            records=records,
        )

        source_label = "Live AWS CloudTrail logs"

        source_metadata = {
            "mode": "aws",
            "region": config.region,
            "lookback_hours": config.lookback_hours,
            "max_events": config.max_events,
            "retrieved_records": len(records),
            "event_limit_reached": (
                len(records) >= config.max_events
            ),
            "investigation_policy": "manual_review_only",
        }

    else:

        # Both synthetic modes use the same login fixture.
        # This preserves evidence consistency with the
        # existing read-only MCP investigation tool.

        login_events = parse_cloudtrail_logs()

        if config.synthetic_dataset == "advanced":

            iam_events = parse_iam_events(
                log_file=ADVANCED_IAM_LOG_PATH,
            )

        else:

            iam_events = parse_iam_events()

        source_label = "Synthetic AWS CloudTrail logs"

        source_metadata = {
            "mode": "synthetic",
            "synthetic_dataset": config.synthetic_dataset,
            "investigation_policy": "controlled_read_only",
        }

    # Phase 2: Detect brute-force activity.

    brute_force_alerts = detect_brute_force(
        events=login_events,
        save_alerts=False,
        return_alerts=True,
    )

    # Phase 3: Detect security-relevant IAM activity.

    iam_findings = detect_suspicious_iam_activity(
        iam_events
    )

    iam_alerts = [
        normalize_iam_alert(alert)
        for alert in iam_findings
    ]

    # Phase 4: Combine current-run alerts.

    alerts = brute_force_alerts + iam_alerts
    if context is not None:
        # Detectors consume one scoped dataset and do not preserve ownership.
        for alert in alerts:
            validate_investigation_scope("tenant", context, alert)
            alert.update(scope_metadata(context))

    # Phase 5: Route alerts according to evidence source.

    investigations = []

    for alert in alerts:

        if context is not None:
            investigation = investigate_alert(
                alert,
                audit_file_path,
                execution_mode="tenant",
                tenant_context=context,
            )

        elif config.aws_enabled:

            investigation = investigate_alert(
                alert,
                audit_file_path,
                data_source="aws",
            )

        else:

            investigation = investigate_alert(
                alert,
                audit_file_path,
            )

        investigations.append(investigation)

    # Phase 6: Build the source-labeled SOC snapshot.

    results = {
        "schema_version": "1.1",
        "run_id": run_id,
        "started_at": started_at,
        "completed_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "data_source": source_label,
        "source_metadata": source_metadata,

        "event_counts": {
            "login_events": len(login_events),
            "iam_events": len(iam_events),
        },

        "summary": build_summary(
            alerts,
            investigations,
        ),

        "iam_summary": build_iam_summary(
            iam_events,
            iam_alerts,
        ),

        "alerts": alerts,
        "investigations": investigations,
    }

    # Phase 7: Export dashboard results.

    saved_path = save_soc_results(
        results,
        output_path,
    )

    print("\n" + "=" * 55)
    print("SentinelAI - Unified SOC Pipeline")
    print("=" * 55)
    print(f"Data source: {source_label}")

    if context is not None:
        print(f"Tenant: {context.tenant_id}")
    elif not config.aws_enabled:
        print(
            f"Synthetic dataset: "
            f"{config.synthetic_dataset}"
        )

    print("\nSOC Summary:")
    print(json.dumps(results["summary"], indent=4))

    print("\nIAM Security Summary:")
    print(json.dumps(results["iam_summary"], indent=4))

    print(f"\nSOC results saved: {saved_path}")

    return results


if __name__ == "__main__":
    mode, context = load_application_scope()
    run_soc_pipeline(execution_mode=mode, tenant_context=context)
