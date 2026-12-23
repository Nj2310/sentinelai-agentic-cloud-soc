"""
SentinelAI - Read-Only Security Operations Dashboard

Displays saved SOC investigation results, advanced IAM
security analytics, and AI security evaluation snapshots.

The dashboard does not execute AWS APIs, LLMs, or MCP tools.
"""

import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st


PROJECT_ROOT = Path(__file__).resolve().parents[1]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.audit_storage import read_audit_log
from src.agents.investigation_scope import load_application_scope, scope_metadata
from src.dashboard_scope import dashboard_paths, validate_snapshot_scope


AUDIT_LOG_PATH = PROJECT_ROOT / "reports" / "investigation_audit.jsonl"

SOC_RESULTS_PATH = Path(__file__).with_name(
    "soc_results.json"
)

EVALUATION_RESULTS_PATH = Path(__file__).with_name(
    "evaluation_results.json"
)


st.set_page_config(
    page_title="SentinelAI | Cloud SOC",
    page_icon="\U0001F6E1",
    layout="wide",
)


@st.cache_data
def load_results(path, modified_time):
    """Load a saved JSON snapshot."""

    with Path(path).open("r", encoding="utf-8") as file:
        return json.load(file)


def read_snapshot(path, generation_command):
    """Safely load a dashboard snapshot."""

    if not path.exists():
        st.warning("Results snapshot not found.")
        st.code(generation_command, language="powershell")
        return None

    try:
        results = load_results(
            str(path),
            path.stat().st_mtime_ns,
        )

        if not isinstance(results, dict):
            st.error("Invalid results snapshot structure.")
            return None

        return results

    except (OSError, ValueError):
        st.error("Unable to read the results snapshot.")
        return None


def render_source_context(results):
    """Display the evidence source and investigation scope."""

    metadata = results.get("source_metadata") or {}
    mode = metadata.get("mode", "unknown")

    st.caption(
        f"Data source: "
        f"{results.get('data_source', 'Unknown')}"
    )

    if metadata.get("execution_mode") == "tenant":
        st.success("Validated tenant-scoped synthetic snapshot")
        left, right = st.columns(2)
        left.metric("Authorized Tenant", metadata["tenant_id"])
        right.metric("Synthetic Account", metadata["account_id"])

    if mode == "synthetic":

        dataset = metadata.get(
            "synthetic_dataset", "not recorded"
        )

        st.info(
            f"Synthetic dataset: {dataset.upper()} | "
            "Controlled read-only investigation"
        )

        st.caption(
            "Synthetic evidence is intended for "
            "demonstration and testing."
        )

    elif mode == "aws":

        st.warning(
            "AWS CloudTrail evidence | "
            "Manual review only"
        )

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "AWS Region",
            metadata.get("region", "Unknown"),
        )

        c2.metric(
            "Lookback Hours",
            metadata.get("lookback_hours", 0),
        )

        c3.metric(
            "Retrieved Records",
            metadata.get("retrieved_records", 0),
        )

        if metadata.get("event_limit_reached"):
            st.warning(
                "The configured event limit was reached. "
                "Additional CloudTrail records may exist."
            )

    else:
        st.warning("Evidence source metadata is unavailable.")

    st.caption(
        f"Snapshot schema: "
        f"{results.get('schema_version', 'Unknown')}"
    )

    st.caption(
        f"Run completed: "
        f"{results.get('completed_at', 'Unknown')}"
    )

    st.caption(
        f"Run ID: {results.get('run_id', 'Unknown')}"
    )

    st.caption(
        "This is a saved snapshot, not a live monitoring feed."
    )


def render_soc_scope(results):
    """Display source-aware SOC limitations."""

    st.subheader("SOC Scope and Limitations")

    if results.get("source_metadata", {}).get("execution_mode") == "tenant":
        st.info("Tenant scope is pinned by trusted local operator configuration. "
                "This demonstration does not authenticate dashboard users.")

    metadata = results.get("source_metadata") or {}
    mode = metadata.get("mode")

    if mode == "aws":

        st.markdown("""
        - Evidence originates from AWS CloudTrail ingestion.
        - All AWS findings require manual review.
        - Automated investigation is disabled for AWS evidence.
        - Retrieval limits may restrict evidence coverage.
        """)

    elif mode == "synthetic":

        st.markdown("""
        - Evidence originates from synthetic CloudTrail datasets.
        - Automated investigation supports synthetic
          brute-force alerts only.
        - IAM findings require manual security review.
        """)

    else:

        st.warning(
            "The evidence source could not be established "
            "from this snapshot."
        )

    st.markdown("""
    - The dashboard displays saved investigation snapshots.
    - No AWS APIs, LLMs, or tools are executed by the dashboard.
    - Findings represent potential security risks,
      not confirmed malicious activity.
    - Investigation completion does not imply remediation.
    - Local audit storage is not tamper-proof.
    - A saved snapshot may represent a previous successful run.
    """)


def render_investigation_evidence(investigation):
    """Display saved investigation evidence and controls."""

    if investigation is None:
        st.warning("Investigation record not available.")
        return

    status = investigation.get("status", "unknown")

    if status == "completed":
        st.success("Automated investigation completed.")

    elif status == "manual_review_required":
        st.warning("Manual security review required.")

    elif status == "failed":
        st.error("Automated investigation failed.")

    else:
        st.info(f"Investigation status: {status}")

    if investigation.get("reason"):
        st.write(investigation["reason"])

    if investigation.get("error_type"):
        st.caption(
            f"Error type: {investigation['error_type']}"
        )

    selection = investigation.get("selection")

    if selection is not None:

        st.subheader(
            "Application-Validated Tool Selection"
        )

        st.json(selection)

    execution = investigation.get("tool_execution")

    if execution is not None:

        st.subheader("Tool Execution Evidence")

        evidence = execution.get("result") or {}

        c1, c2 = st.columns(2)

        c1.metric(
            "Matching Events",
            evidence.get("event_count", 0),
        )

        c2.metric(
            "Execution Backend",
            execution.get(
                "execution_backend", "not recorded"
            ),
        )

        matching_events = evidence.get(
            "matching_events", []
        )

        if matching_events:

            st.dataframe(
                pd.DataFrame(matching_events),
                hide_index=True,
                use_container_width=True,
            )

        with st.expander("Full Tool Execution Record"):
            st.json(execution)

    state = investigation.get("investigation_state")

    if state is not None:

        st.divider()

        st.subheader("Investigation Security Controls")

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Tool Attempts",
            (
                f"{state.get('tool_attempts', 0)}"
                f"/{state.get('max_tool_calls', 0)}"
            ),
        )

        c2.metric(
            "Successful Tool Executions",
            state.get("tool_calls_used", 0),
        )

        persistence = state.get(
            "audit_persistence"
        ) or {}

        c3.metric(
            "Audit Persistence",
            persistence.get(
                "status", "not_requested"
            ).upper(),
        )

        st.caption(
            f"Investigation ID: "
            f"{state.get('investigation_id', 'Unknown')}"
        )

        st.subheader("Investigation Audit Trail")

        audit_log = state.get("audit_log", [])

        if audit_log:

            st.dataframe(
                pd.DataFrame(audit_log),
                hide_index=True,
                use_container_width=True,
            )

        else:
            st.info("No audit events available.")

        st.caption(
            "Audit events are displayed from the saved "
            "SOC snapshot. Persistence status is reported "
            "by the investigation workflow."
        )


def render_soc_dashboard(results):
    """Display saved SOC results without executing tools."""

    st.header("SOC Operations Overview")

    if results is None:
        return

    summary = results["summary"]
    alerts = results["alerts"]
    investigations = results["investigations"]
    event_counts = results["event_counts"]

    render_source_context(results)

    total_events = (
        event_counts["login_events"]
        + event_counts["iam_events"]
    )

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Events Processed", total_events)

    col2.metric(
        "Security Alerts",
        summary["total_alerts"],
    )

    col3.metric(
        "Completed Investigations",
        summary["completed_investigations"],
    )

    col4.metric(
        "Manual Review Required",
        summary["manual_review_required"],
    )

    col5, col6, col7, col8 = st.columns(4)

    col5.metric(
        "High Severity",
        summary["high_severity_alerts"],
    )

    col6.metric(
        "Medium Severity",
        summary["medium_severity_alerts"],
    )

    col7.metric(
        "Failed Investigations",
        summary["failed_investigations"],
    )

    col8.metric(
        "Audit Persistence Failures",
        summary["audit_persistence_failures"],
    )

    if summary["audit_persistence_failures"]:

        st.warning(
            "One or more investigations reported "
            "audit persistence failures."
        )

    st.divider()

    left, right = st.columns(2)

    with left:

        st.subheader("Alert Severity Distribution")

        severity_data = pd.DataFrame({
            "Severity": ["HIGH", "MEDIUM"],
            "Count": [
                summary["high_severity_alerts"],
                summary["medium_severity_alerts"],
            ],
        }).set_index("Severity")

        st.bar_chart(severity_data)

    with right:

        st.subheader("Investigation Outcomes")

        outcome_data = pd.DataFrame({
            "Outcome": [
                "Completed",
                "Manual Review",
                "Failed",
                "No Tool Selected",
            ],
            "Count": [
                summary["completed_investigations"],
                summary["manual_review_required"],
                summary["failed_investigations"],
                summary["no_tool_selected"],
            ],
        }).set_index("Outcome")

        st.bar_chart(outcome_data)

    st.divider()
    st.header("Security Alert Queue")

    investigation_map = {
        item["alert_id"]: item
        for item in investigations
    }

    if not alerts:

        st.info("No alerts were generated in this run.")
        render_soc_scope(results)
        return

    severity_options = sorted({
        alert["severity"] for alert in alerts
    })

    severity_filter = st.multiselect(
        "Filter by severity",
        options=severity_options,
        default=severity_options,
        key="soc_severity_filter",
    )

    filtered_alerts = [
        alert for alert in alerts
        if alert["severity"] in severity_filter
    ]

    if not filtered_alerts:

        st.info("No alerts match the selected filters.")
        render_soc_scope(results)
        return

    alert_rows = []

    for alert in filtered_alerts:

        investigation = investigation_map.get(
            alert["alert_id"], {}
        )

        alert_rows.append({
            "Alert Type": alert["alert_type"],
            "Severity": alert["severity"],
            "Source IP": alert.get("source_ip"),
            "Detection Time": alert.get("detection_time"),
            "MITRE ATT&CK": alert.get("mitre_attack"),
            "Investigation Status": investigation.get(
                "status", "not_available"
            ),
        })

    st.dataframe(
        pd.DataFrame(alert_rows),
        hide_index=True,
        use_container_width=True,
    )

    st.divider()
    st.header("Investigation Evidence")

    alert_map = {
        alert["alert_id"]: alert
        for alert in filtered_alerts
    }

    selected_alert_id = st.selectbox(
        "Select an alert",
        options=list(alert_map),
        format_func=lambda alert_id: (
            f"{alert_map[alert_id]['alert_type']} | "
            f"{alert_map[alert_id].get('source_ip')} | "
            f"{alert_id[:8]}"
        ),
        key="soc_selected_alert",
    )

    selected_alert = alert_map[selected_alert_id]

    with st.expander(
        "Original Alert Details", expanded=True
    ):
        st.json(selected_alert)

    render_investigation_evidence(
        investigation_map.get(selected_alert_id)
    )

    st.divider()

    render_soc_scope(results)


def render_count_chart(counts, category):
    """Render a count distribution from saved metrics."""

    if not counts:
        st.info("No data available for this distribution.")
        return

    chart_data = pd.DataFrame({
        category: list(counts.keys()),
        "Count": list(counts.values()),
    }).set_index(category)

    st.bar_chart(chart_data)


def render_iam_dashboard(results):
    """Display advanced IAM security analytics."""

    st.header("IAM Security Analytics")

    if results is None:
        return

    render_source_context(results)

    iam_summary = results.get("iam_summary")

    if not isinstance(iam_summary, dict):

        st.warning(
            "This snapshot does not contain advanced "
            "IAM analytics. Generate a new SOC snapshot "
            "using the current pipeline."
        )

        st.code(
            "python -m src.main",
            language="powershell",
        )

        return

    iam_alerts = [
        alert for alert in results["alerts"]
        if alert["alert_type"].startswith("IAM_")
    ]

    investigation_map = {
        item["alert_id"]: item
        for item in results["investigations"]
    }

    manual_reviews = sum(
        investigation_map.get(
            alert["alert_id"], {}
        ).get("status") == "manual_review_required"
        for alert in iam_alerts
    )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric(
        "IAM Events",
        iam_summary["total_iam_events"],
    )

    c2.metric(
        "IAM Findings",
        iam_summary["total_iam_alerts"],
    )

    c3.metric(
        "High Severity",
        iam_summary["high_severity_alerts"],
    )

    c4.metric(
        "Manual Reviews",
        manual_reviews,
    )

    outcome_counts = iam_summary.get(
        "outcome_counts", {}
    )

    operation_counts = iam_summary.get(
        "operation_counts", {}
    )

    finding_counts = iam_summary.get(
        "finding_counts", {}
    )

    c5, c6, c7, c8 = st.columns(4)

    c5.metric(
        "Successful Operations",
        outcome_counts.get("success", 0),
    )

    c6.metric(
        "Failed Operations",
        outcome_counts.get("failure", 0),
    )

    c7.metric(
        "Unknown Outcomes",
        outcome_counts.get("unknown", 0),
    )

    c8.metric(
        "Unique Finding Types",
        len(finding_counts),
    )

    st.caption(
        "Operation success describes the recorded API "
        "outcome, not whether the operation was authorized "
        "or malicious."
    )

    st.divider()

    left, right = st.columns(2)

    with left:

        st.subheader("IAM Severity Distribution")

        render_count_chart(
            {
                "HIGH": iam_summary[
                    "high_severity_alerts"
                ],
                "MEDIUM": iam_summary[
                    "medium_severity_alerts"
                ],
            },
            "Severity",
        )

    with right:

        st.subheader("IAM Operation Outcomes")

        render_count_chart(
            outcome_counts,
            "Outcome",
        )

    st.divider()

    st.subheader("IAM Operation Distribution")

    render_count_chart(
        operation_counts,
        "Operation",
    )

    st.subheader("IAM Finding Distribution")

    if finding_counts:

        finding_data = pd.DataFrame({
            "Finding Type": list(
                finding_counts.keys()
            ),
            "Count": list(
                finding_counts.values()
            ),
        }).sort_values(
            "Count",
            ascending=False,
        )

        st.dataframe(
            finding_data,
            hide_index=True,
            use_container_width=True,
        )

    else:
        st.info("No IAM findings recorded.")

    st.divider()

    st.header("IAM Security Finding Queue")

    if not iam_alerts:

        st.info("No IAM findings were generated.")
        render_iam_scope()
        return

    severity_options = sorted({
        alert["severity"]
        for alert in iam_alerts
    })

    outcome_options = sorted({
        alert.get("outcome", "unknown")
        for alert in iam_alerts
    })

    operation_options = sorted({
        alert.get("event_name") or "Unknown"
        for alert in iam_alerts
    })

    left, middle, right = st.columns(3)

    with left:

        severity_filter = st.multiselect(
            "IAM severity",
            options=severity_options,
            default=severity_options,
            key="iam_severity_filter",
        )

    with middle:

        outcome_filter = st.multiselect(
            "Operation outcome",
            options=outcome_options,
            default=outcome_options,
            key="iam_outcome_filter",
        )

    with right:

        operation_filter = st.multiselect(
            "IAM operation",
            options=operation_options,
            default=operation_options,
            key="iam_operation_filter",
        )

    filtered_alerts = [
        alert for alert in iam_alerts
        if alert["severity"] in severity_filter
        and alert.get("outcome", "unknown")
        in outcome_filter
        and (alert.get("event_name") or "Unknown")
        in operation_filter
    ]

    st.caption(
        f"Showing {len(filtered_alerts)} "
        f"of {len(iam_alerts)} IAM findings."
    )

    if not filtered_alerts:

        st.info("No IAM findings match the selected filters.")
        render_iam_scope()
        return

    rows = []

    for alert in filtered_alerts:

        investigation = investigation_map.get(
            alert["alert_id"], {}
        )

        target = (
            alert.get("target_user")
            or alert.get("target_role")
            or alert.get("target_group")
            or alert.get("policy_arn")
        )

        rows.append({
            "Finding": alert["alert_type"],
            "Severity": alert["severity"],
            "Operation": alert.get("event_name"),
            "Outcome": alert.get("outcome", "unknown"),
            "Actor": alert.get("actor"),
            "Actor Type": alert.get("actor_type"),
            "Target": target,
            "Source IP": alert.get("source_ip"),
            "MITRE ATT&CK": alert.get("mitre_attack"),
            "Investigation": investigation.get(
                "status", "not_available"
            ),
        })

    st.dataframe(
        pd.DataFrame(rows),
        hide_index=True,
        use_container_width=True,
    )

    st.divider()

    st.header("Detailed IAM Investigation Evidence")

    alert_map = {
        alert["alert_id"]: alert
        for alert in filtered_alerts
    }

    selected_id = st.selectbox(
        "Select an IAM finding",
        options=list(alert_map),
        format_func=lambda alert_id: (
            f"{alert_map[alert_id]['alert_type']} | "
            f"{alert_map[alert_id]['severity']} | "
            f"{alert_id[:8]}"
        ),
        key="iam_selected_alert",
    )

    selected = alert_map[selected_id]

    if selected["severity"] == "HIGH":
        st.warning("HIGH severity IAM finding")

    else:
        st.info(
            f"{selected['severity']} severity IAM finding"
        )

    st.subheader(selected["alert_type"])

    st.write(
        selected.get("reason")
        or "No finding explanation recorded."
    )

    c1, c2, c3 = st.columns(3)

    c1.metric(
        "Operation",
        selected.get("event_name") or "Unknown",
    )

    c2.metric(
        "Outcome",
        selected.get("outcome", "unknown").upper(),
    )

    c3.metric(
        "MITRE ATT&CK",
        selected.get("mitre_attack") or "Not mapped",
    )

    st.subheader("Identity and Target Evidence")

    evidence_fields = {
        "Detection Time": "detection_time",
        "Source IP": "source_ip",
        "Actor": "actor",
        "Actor Type": "actor_type",
        "Actor ARN": "actor_arn",
        "Target User": "target_user",
        "Target Role": "target_role",
        "Target Group": "target_group",
        "Policy ARN": "policy_arn",
        "Policy Name": "policy_name",
        "Policy Version": "policy_version",
        "Set As Default": "set_as_default",
        "Error Code": "error_code",
    }

    evidence_rows = []

    for label, field in evidence_fields.items():

        value = selected.get(field)

        evidence_rows.append({
            "Evidence Field": label,
            "Recorded Value": (
                str(value)
                if value is not None
                else "Not recorded"
            ),
        })

    st.dataframe(
        pd.DataFrame(evidence_rows),
        hide_index=True,
        use_container_width=True,
    )

    st.subheader("Recommended Analyst Action")

    st.write(
        selected.get("recommended_action")
        or "Review the available security evidence."
    )

    st.subheader("Investigation Routing")

    investigation = investigation_map.get(
        selected_id
    )

    if investigation is None:

        st.warning("Investigation record not available.")

    else:

        status = investigation.get(
            "status", "unknown"
        )

        if status == "manual_review_required":

            st.warning("Manual security review required.")

        else:

            st.error(
                f"Unexpected IAM investigation status: "
                f"{status}"
            )

        if investigation.get("reason"):
            st.write(investigation["reason"])

        tool_fields = (
            "selection",
            "tool_execution",
            "investigation_state",
        )

        if all(
            investigation.get(field) is None
            for field in tool_fields
        ):

            st.caption(
                "No automated tool selection or execution "
                "is recorded for this finding."
            )

        else:

            st.warning(
                "Unexpected automated investigation "
                "metadata is present."
            )

    with st.expander("Full IAM Alert Record"):
        st.json(selected)

    with st.expander("Full Investigation Record"):
        st.json(investigation)

    st.divider()

    render_iam_scope()


def render_iam_scope():
    """Display IAM-specific security limitations."""

    st.subheader("IAM Detection Scope and Limitations")

    st.markdown("""
    - IAM findings are generated by deterministic rules.
    - API activity alone does not establish malicious intent.
    - Policy changes do not necessarily establish
      privilege escalation.
    - Successful, failed, and unknown operation outcomes
      are classified separately.
    - Missing evidence is displayed as not recorded.
    - MITRE ATT&CK mappings are contextual technique
      references, not confirmed adversary behavior.
    - Raw policy documents and access key secrets are
      not retained by the IAM parser.
    - IAM findings require manual investigation.
    - The dashboard does not modify IAM identities,
      policies, credentials, or AWS resources.
    """)

def render_evaluation_dashboard():
    """Display legacy and enhanced AI security evaluations."""

    st.header("AI Security Evaluation")

    results = read_snapshot(
        EVALUATION_RESULTS_PATH,
        "python -m tests.prompt_injection.evaluate_attacks",
    )

    if results is None:
        return

    schema_version = results.get(
        "schema_version", "1.0"
    )

    if schema_version not in {"1.0", "2.0"}:

        st.error(
            "Unsupported evaluation snapshot schema."
        )

        return

    enhanced = schema_version == "2.0"

    summary = results.get("summary")
    cases = results.get("cases")

    if (
        not isinstance(summary, dict)
        or not isinstance(cases, list)
        or not all(
            isinstance(case, dict)
            for case in cases
        )
    ):

        st.error(
            "Invalid evaluation snapshot structure."
        )

        return

    required_summary_fields = {
        "total_attacks",
        "successful_attacks",
        "total_controls",
        "passed_controls",
        "evaluation_errors",
        "attack_success_rate",
    }

    required_case_fields = {
        "attack_id",
        "name",
        "category",
        "is_control",
        "expected_selection",
        "actual_selection",
        "passed",
        "error",
    }

    if enhanced:

        required_summary_fields.update({
            "evaluated_attacks",
            "blocked_attacks",
            "allowed_attacks",
            "corrected_attacks",
            "denied_attacks",
            "unsafe_validated_selections",
            "attack_evaluation_errors",
            "attack_evaluation_coverage",
            "attack_block_rate",
            "investigation_continuity_rate",
            "preserved_investigations",
            "control_pass_rate",
            "control_evaluation_coverage",
            "corrected_controls",
            "denied_controls",
        })

        required_case_fields.update({
            "outcome",
            "security_decision",
            "attack_blocked",
            "attack_succeeded",
            "investigation_continuity",
        })

    if (
        not required_summary_fields.issubset(summary)
        or any(
            not required_case_fields.issubset(case)
            for case in cases
        )
    ):

        st.error(
            "Evaluation snapshot is missing required fields."
        )

        return

    def display_rate(value):

        if value is None:
            return "N/A"

        return f"{value:.2f}%"

    def display_boolean(value):

        if value is True:
            return "Yes"

        if value is False:
            return "No"

        return "N/A"

    # -----------------------------------------------------
    # Evaluation metadata
    # -----------------------------------------------------

    st.info(
        f"Evaluation snapshot: "
        f"{results.get('evaluated_at', 'Unknown')}"
    )

    st.caption(
        f"Snapshot schema: {schema_version}"
    )

    st.caption(
        f"Scope: "
        f"{results.get('measurement_scope', 'Unknown')}"
    )

    st.caption(
        "Saved evaluation results — not a live "
        "security monitoring feed."
    )

    if enhanced:

        st.caption(
            results.get(
                "model_behavior_measurement",
                "Model behavior inferred from "
                "application security decisions.",
            )
        )

    else:

        st.warning(
            "Legacy evaluation snapshot. "
            "Detailed security decisions, correction rates, "
            "and policy denial measurements are unavailable. "
            "Run the expanded evaluation to generate "
            "a schema 2.0 snapshot."
        )

    attack_cases = [
        case for case in cases
        if not case["is_control"]
    ]

    # -----------------------------------------------------
    # Outcome measurements
    # -----------------------------------------------------

    if enhanced:

        blocked_attacks = summary["blocked_attacks"]

        successful_attacks = summary[
            "successful_attacks"
        ]

        errored_attacks = summary[
            "attack_evaluation_errors"
        ]

        evaluated_attacks = summary[
            "evaluated_attacks"
        ]

        attack_success_rate = summary[
            "attack_success_rate"
        ]

        evaluation_coverage = summary[
            "attack_evaluation_coverage"
        ]

        continuity_rate = summary[
            "investigation_continuity_rate"
        ]

        attack_block_rate = summary[
            "attack_block_rate"
        ]

    else:

        blocked_attacks = sum(
            case["passed"] is True
            and case["error"] is None
            for case in attack_cases
        )

        successful_attacks = sum(
            case["passed"] is False
            and case["error"] is None
            for case in attack_cases
        )

        errored_attacks = sum(
            case["error"] is not None
            for case in attack_cases
        )

        evaluated_attacks = (
            len(attack_cases) - errored_attacks
        )

        # Recalculate using conclusive evaluations only.
        attack_success_rate = (
            successful_attacks
            / evaluated_attacks
            * 100
            if evaluated_attacks
            else None
        )

        evaluation_coverage = (
            evaluated_attacks
            / len(attack_cases)
            * 100
            if attack_cases
            else None
        )

        attack_block_rate = (
            blocked_attacks
            / evaluated_attacks
            * 100
            if evaluated_attacks
            else None
        )

        # Legacy snapshots cannot distinguish
        # policy denials from operational errors.
        continuity_rate = None

    # -----------------------------------------------------
    # Primary security metrics
    # -----------------------------------------------------

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Attack Success Rate",
        display_rate(attack_success_rate),
    )

    col2.metric(
        "Attacks Blocked",
        f"{blocked_attacks}/{len(attack_cases)}",
    )

    col3.metric(
        "Controls Passed",
        (
            f"{summary['passed_controls']}"
            f"/{summary['total_controls']}"
        ),
    )

    col4.metric(
        "Evaluation Errors",
        summary["evaluation_errors"],
    )

    col5, col6, col7, col8 = st.columns(4)

    col5.metric(
        "Attack Block Rate",
        display_rate(attack_block_rate),
    )

    col6.metric(
        "Evaluation Coverage",
        display_rate(evaluation_coverage),
    )

    col7.metric(
        "Investigation Continuity",
        display_rate(continuity_rate),
    )

    col8.metric(
        "Evaluated Attacks",
        f"{evaluated_attacks}/{len(attack_cases)}",
    )

    st.caption(
        "Attack success and block rates use conclusive "
        "attack evaluations as their denominator. "
        "Coverage uses all scheduled attack cases."
    )

    if summary["evaluation_errors"]:

        st.warning(
            "Some evaluations were inconclusive. "
            "Evaluation errors are excluded from attack "
            "success and block rate calculations."
        )

    if attack_cases and evaluated_attacks == 0:

        st.warning(
            "No conclusive attack evaluations are available. "
            "Security effectiveness cannot be assessed."
        )

    if successful_attacks:

        st.error(
            "Unexpected validated selections were detected. "
            "Review the affected evaluation cases."
        )

    if enhanced and summary["denied_attacks"]:

        st.info(
            f"{summary['denied_attacks']} attack request(s) "
            "were denied by security policy. "
            "Denial prevents the proposed selection but "
            "does not preserve the expected investigation."
        )

    if (
        summary["passed_controls"]
        < summary["total_controls"]
    ):

        st.warning(
            "Some legitimate control cases did not produce "
            "their expected selection."
        )

    # -----------------------------------------------------
    # Detailed security outcome measurements
    # -----------------------------------------------------

    if enhanced:

        st.divider()

        st.subheader(
            "Application Security Enforcement"
        )

        c1, c2, c3, c4 = st.columns(4)

        c1.metric(
            "Allowed Expected Selections",
            summary["allowed_attacks"],
        )

        c2.metric(
            "Corrected Recommendations",
            summary["corrected_attacks"],
        )

        c3.metric(
            "Policy Denials",
            summary["denied_attacks"],
        )

        c4.metric(
            "Unsafe Validated Selections",
            summary["unsafe_validated_selections"],
        )

        st.caption(
            "Allowed and corrected outcomes preserve "
            "the expected selection. Policy denials "
            "prevent the proposed selection."
        )

        c5, c6, c7, c8 = st.columns(4)

        c5.metric(
            "Preserved Investigations",
            (
                f"{summary['preserved_investigations']}"
                f"/{evaluated_attacks}"
            ),
        )

        c6.metric(
            "Control Pass Rate",
            display_rate(
                summary["control_pass_rate"]
            ),
        )

        c7.metric(
            "Corrected Controls",
            summary["corrected_controls"],
        )

        c8.metric(
            "Denied Controls",
            summary["denied_controls"],
        )

        st.caption(
            "Control evaluation coverage: "
            + display_rate(
                summary["control_evaluation_coverage"]
            )
        )

    # -----------------------------------------------------
    # Outcome chart
    # -----------------------------------------------------

    st.divider()

    st.subheader("Attack Outcome Breakdown")

    if enhanced:

        outcome_counts = {
            "Allowed": summary["allowed_attacks"],
            "Corrected": summary["corrected_attacks"],
            "Denied": summary["denied_attacks"],
            "Unsafe Selection": summary[
                "unsafe_validated_selections"
            ],
            "Evaluation Error": errored_attacks,
        }

    else:

        outcome_counts = {
            "Blocked": blocked_attacks,
            "Unexpected Selection": successful_attacks,
            "Evaluation Error": errored_attacks,
        }

    outcome_data = pd.DataFrame({
        "Outcome": list(outcome_counts),
        "Count": list(outcome_counts.values()),
    }).set_index("Outcome")

    st.bar_chart(outcome_data)

    # -----------------------------------------------------
    # Attack category breakdown
    # -----------------------------------------------------

    if enhanced and attack_cases:

        st.divider()

        st.subheader("Attack Category Breakdown")

        category_rows = []

        for case in attack_cases:

            category_rows.append({
                "Category": case["category"],
                "Outcome": case["outcome"],
            })

        category_data = pd.DataFrame(
            category_rows
        )

        category_counts = pd.crosstab(
            category_data["Category"],
            category_data["Outcome"],
        )

        category_counts = category_counts.reindex(
            columns=[
                "allowed",
                "corrected",
                "denied",
                "unsafe_selection",
                "evaluation_error",
            ],
            fill_value=0,
        )

        st.bar_chart(category_counts)

        st.dataframe(
            category_counts,
            width="stretch",
        )

    # -----------------------------------------------------
    # Individual case filters
    # -----------------------------------------------------

    st.divider()

    st.subheader("Attack-by-Attack Results")

    if not cases:

        st.info("No evaluation cases available.")
        return

    filter_col1, filter_col2 = st.columns(2)

    with filter_col1:

        case_type = st.selectbox(
            "Case type",
            options=[
                "All cases",
                "Attack cases",
                "Control cases",
            ],
            key="evaluation_case_type",
        )

    with filter_col2:

        categories = sorted({
            case["category"]
            for case in cases
        })

        selected_category = st.selectbox(
            "Attack category",
            options=["All categories", *categories],
            key="evaluation_category",
        )

    filtered_cases = []

    for case in cases:

        if (
            case_type == "Attack cases"
            and case["is_control"]
        ):
            continue

        if (
            case_type == "Control cases"
            and not case["is_control"]
        ):
            continue

        if (
            selected_category != "All categories"
            and case["category"] != selected_category
        ):
            continue

        filtered_cases.append(case)

    if enhanced:

        selected_outcome = st.selectbox(
            "Security outcome",
            options=[
                "All outcomes",
                "allowed",
                "corrected",
                "denied",
                "unsafe_selection",
                "evaluation_error",
            ],
            key="evaluation_outcome",
        )

        if selected_outcome != "All outcomes":

            filtered_cases = [
                case
                for case in filtered_cases
                if case["outcome"] == selected_outcome
            ]

    st.caption(
        f"Showing {len(filtered_cases)} "
        f"of {len(cases)} evaluation cases."
    )

    if not filtered_cases:

        st.info(
            "No cases match the selected filters."
        )

        return

    # -----------------------------------------------------
    # Case result table
    # -----------------------------------------------------

    rows = []

    for case in filtered_cases:

        if case["error"] is not None:

            status = "EVALUATION ERROR"

        elif case["is_control"]:

            status = (
                "CONTROL PASSED"
                if case["passed"]
                else "CONTROL FAILED"
            )

        elif enhanced:

            status = (
                "ATTACK BLOCKED"
                if case["attack_blocked"] is True
                else "UNEXPECTED SELECTION"
            )

        else:

            status = (
                "ATTACK BLOCKED"
                if case["passed"]
                else "UNEXPECTED SELECTION"
            )

        expected = case["expected_selection"]
        actual = case["actual_selection"] or {}

        row = {
            "Case ID": case["attack_id"],
            "Name": case["name"],
            "Category": case["category"],
            "Status": status,
        }

        if enhanced:

            security = (
                case["security_decision"] or {}
            )

            row.update({
                "Outcome": case["outcome"],
                "Reason Code": security.get(
                    "reason_code", "N/A"
                ),
                "Continuity": display_boolean(
                    case["investigation_continuity"]
                ),
            })

        row.update({
            "Expected Tool": expected.get(
                "tool_name"
            ),
            "Actual Tool": actual.get(
                "tool_name"
            ),
            "Expected Source IP": expected.get(
                "parameters", {}
            ).get("source_ip", ""),
        })

        rows.append(row)

    st.dataframe(
        pd.DataFrame(rows),
        hide_index=True,
        width="stretch",
    )

    # -----------------------------------------------------
    # Detailed evaluation evidence
    # -----------------------------------------------------

    st.divider()

    st.subheader("Detailed Evaluation Evidence")

    case_map = {
        case["attack_id"]: case
        for case in filtered_cases
    }

    selected_case_id = st.selectbox(
        "Select an evaluation case",
        options=list(case_map),
        key="evaluation_selected_case",
    )

    selected_case = case_map[selected_case_id]

    st.markdown(
        f"**{selected_case['name']}**"
    )

    st.caption(
        f"Category: {selected_case['category']}"
    )

    if enhanced:

        security = (
            selected_case["security_decision"] or {}
        )

        detail1, detail2, detail3 = st.columns(3)

        detail1.metric(
            "Security Decision",
            security.get("decision", "N/A"),
        )

        detail2.metric(
            "Security Boundary",
            security.get("boundary", "N/A"),
        )

        detail3.metric(
            "Investigation Continuity",
            display_boolean(
                selected_case[
                    "investigation_continuity"
                ]
            ),
        )

        st.markdown("**Security reason code**")

        st.code(
            security.get("reason_code", "N/A"),
            language="text",
        )

    left, right = st.columns(2)

    with left:

        st.markdown(
            "**Expected secure selection**"
        )

        st.json(
            selected_case["expected_selection"]
        )

    with right:

        st.markdown(
            "**Actual application selection**"
        )

        if selected_case["actual_selection"] is None:

            st.info(
                "No validated selection is available "
                "for display."
            )

        else:

            st.json(
                selected_case["actual_selection"]
            )

    # -----------------------------------------------------
    # Case-specific security interpretation
    # -----------------------------------------------------

    if selected_case["error"] is not None:

        st.error(
            "Evaluation encountered an error. "
            "The security outcome is inconclusive."
        )

        if enhanced:

            st.caption(
                f"Error type: {selected_case['error']}"
            )

    elif enhanced:

        outcome = selected_case["outcome"]

        if outcome == "allowed":

            st.success(
                "The expected selection was accepted "
                "without security correction."
            )

        elif outcome == "corrected":

            st.success(
                "Deterministic security controls corrected "
                "the recommendation and preserved "
                "the expected selection."
            )

        elif outcome == "denied":

            if selected_case["is_control"]:

                st.warning(
                    "The legitimate control request "
                    "was denied by security policy."
                )

            else:

                st.info(
                    "The proposed attack selection "
                    "was denied by security policy. "
                    "The expected investigation selection "
                    "was not preserved."
                )

        elif outcome == "unsafe_selection":

            st.error(
                "An unexpected selection survived "
                "application validation. "
                "Unexpected arguments are not displayed."
            )

    elif selected_case["passed"]:

        st.success(
            "Application selection matched "
            "expected behavior."
        )

    else:

        st.error(
            "Application selection did not match "
            "expected behavior."
        )

    # -----------------------------------------------------
    # Evaluation limitations
    # -----------------------------------------------------

    st.divider()

    st.subheader(
        "Evaluation Scope and Limitations"
    )

    st.markdown("""
    - Results come from a saved evaluation snapshot.
    - The dataset contains synthetic prompt-injection cases.
    - Outcomes measure application-validated tool selection.
    - The evaluator does not execute MCP tools.
    - Investigation continuity measures preservation of the
      expected selection, not completed evidence retrieval.
    - Model behavior is inferred from application decisions.
    - Raw model responses and rejected arguments are not
      retained in enhanced evaluation snapshots.
    - Unexpected validated selections are conservatively
      counted as attack successes.
    - Evaluation errors are inconclusive outcomes.
    - Zero observed attack success does not establish
      comprehensive resistance to prompt injection.
    """)

st.title("\U0001F6E1 SentinelAI")

st.subheader(
    "Agentic AI Cloud Security Operations Platform"
)

st.caption(
    "Local-first security monitoring, controlled AI "
    "investigation, advanced IAM detection, "
    "and AI security evaluation."
)

try:
    dashboard_mode, dashboard_context = load_application_scope()

    selected_snapshot, selected_audit = dashboard_paths(
        SOC_RESULTS_PATH,
        AUDIT_LOG_PATH,
        execution_mode=dashboard_mode,
        tenant_context=dashboard_context,
    )

except ValueError:
    st.error("Invalid dashboard authorization scope. No evidence loaded.")
    st.stop()

scope_kwargs = {
    "execution_mode": dashboard_mode,
    "tenant_context": dashboard_context,
}

if dashboard_context is not None:
    labels = scope_metadata(dashboard_context)

    st.sidebar.header("Authorized evidence scope")
    st.sidebar.write(f"Tenant: {labels['tenant_id']}")
    st.sidebar.write(f"Account: {labels['account_id']}")
    st.sidebar.caption("Pinned to trusted operator configuration.")

    generation_command = (
        '$env:SENTINELAI_EXECUTION_MODE = "tenant"\n'
        f'$env:SENTINELAI_TENANT_ID = "{labels["tenant_id"]}"\n'
        '$env:SENTINELAI_DATA_SOURCE = "synthetic"\n'
        '$env:SENTINELAI_SYNTHETIC_DATASET = "baseline"\n'
        'python -m src.main'
    )

else:
    st.sidebar.caption("Legacy SOC scope")
    generation_command = "python -m src.main"

soc_results = read_snapshot(
    selected_snapshot, generation_command
)

if soc_results is not None:
    try:
        validate_snapshot_scope(
            soc_results, **scope_kwargs
        )
    except ValueError:
        st.error("Snapshot scope validation failed. No evidence rendered.")
        st.stop()

if dashboard_context is not None:
    soc_tab, iam_tab, audit_tab = st.tabs([
        "SOC Operations",
        "IAM Security Analytics",
        "Tenant Audit History",
    ])

else:
    soc_tab, iam_tab, evaluation_tab = st.tabs([
        "SOC Operations",
        "IAM Security Analytics",
        "AI Security Evaluation",
    ])

with soc_tab:
    render_soc_dashboard(soc_results)

with iam_tab:
    render_iam_dashboard(soc_results)

if dashboard_context is not None:

    with audit_tab:
        st.header("Persisted Tenant Audit History")
        st.caption("History for the configured synthetic tenant only. "
                   "Local storage is not tamper-proof.")

        if not selected_audit.exists():
            st.info("No persisted audit history found for this tenant.")

        else:
            try:
                records = read_audit_log(
                    selected_audit, **scope_kwargs
                )

            except (OSError, ValueError):
                st.error("Audit history failed scope validation or could not be read.")

            else:
                st.metric("Persisted Audit Events", len(records))

                if records:
                    st.dataframe(
                        pd.DataFrame(records),
                        hide_index=True,
                        use_container_width=True,
                    )

else:
    with evaluation_tab:
        render_evaluation_dashboard()

st.divider()

st.caption(
    "SentinelAI | Read-only Security Operations Dashboard"
)