import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from iam_parser import parse_iam_events
from iam_detector import detect_suspicious_iam_activity
# from investigation_tools import lookup_login_activity
from src.agents.investigation_tools import lookup_login_activity
from src.agents.llm_client import generate_security_analysis
from src.agents.tenant_context import TenantContext
from src.agents.tenant_evidence import (
    load_tenant_iam_events,
    lookup_tenant_login_activity,
)
from src.agents.mcp_client import validate_mcp_response, validate_source_ip
from src.agents.investigation_scope import (
    load_application_scope,
    scope_metadata,
    validate_investigation_scope,
)

def investigate_alert(
    alert,
    use_ai=False,
    *,
    execution_mode: str = "legacy",
    tenant_context: TenantContext | None = None,
    analysis_evidence_source: str | None = None,
):
    """Create a read-only, structured IAM investigation."""

    context = validate_investigation_scope(
        execution_mode, tenant_context, alert
    )
    investigation = {
        "alert_type": alert.get("alert_type"),
        "actor": alert.get("actor"),
        "source_ip": alert.get("source_ip"),
        "severity": alert.get("severity"),
        "findings": [],
        "recommended_actions": [],
        "status": "investigation_complete",
    }

    if context is not None:
        investigation.update(scope_metadata(context))

    if alert.get("alert_type") == "IAM_SELF_ACCESS_KEY_CREATION":
        investigation["findings"].append(
            "IAM user created an access key for their own account."
        )

        investigation["recommended_actions"].extend([
            "Verify whether the access key creation was authorized.",
            "Review recent CloudTrail activity for the IAM user.",
            "Check for unusual source IP addresses or login activity.",
        ])
    
    source_ip = alert.get("source_ip")

    if source_ip:
        if context is None:
            login_evidence = lookup_login_activity(source_ip)
        else:
            source_ip = validate_source_ip(source_ip)
            login_evidence = lookup_tenant_login_activity(
                source_ip, tenant_context=context
            )
            login_evidence = validate_mcp_response(
                login_evidence,
                source_ip,
                execution_mode="tenant",
                tenant_context=context,
            )
            investigation["source_ip"] = source_ip

        investigation["login_evidence"] = {
            "source_ip": source_ip,
            "event_count": login_evidence["event_count"],
            "matching_events": login_evidence["matching_events"],
        }

        if context is not None:
            investigation["login_evidence"].update(scope_metadata(context))

        if login_evidence["event_count"] > 0:
            investigation["findings"].append(
                f"Found {login_evidence['event_count']} "
                "login events associated with the alert source IP."
            )
        else:
            investigation["findings"].append(
                "No matching login events found in the available "
                "CloudTrail dataset for this source IP."
            )
        if use_ai:
            investigation["ai_analysis"] = generate_security_analysis(
                investigation,
                execution_mode=execution_mode,
                tenant_context=context,
                evidence_source=analysis_evidence_source,
            )

    return investigation


if __name__ == "__main__":
    mode, context = load_application_scope()
    events = (
        load_tenant_iam_events(context)
        if context is not None
        else parse_iam_events()
    )
    alerts = detect_suspicious_iam_activity(events)

    print("\nSentinelAI - SOC Investigation Results")
    print("=" * 55)

    for alert in alerts:
        if context is not None:
            alert.update(scope_metadata(context))
        result = investigate_alert(
            alert, execution_mode=mode, tenant_context=context
        )
        print(json.dumps(result, indent=4))