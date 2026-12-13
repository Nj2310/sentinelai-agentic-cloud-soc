from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

from src.agents.tool_selector import select_investigation_tool
from src.agents.tool_executor import execute_tool
from src.agents.audit_storage import save_audit_log

from src.agents.investigation_state import (
    create_investigation_state,
    update_investigation_state,
    record_tool_execution,
    record_tool_attempt,
)

from src.agents.security_decisions import (
    SecurityPolicyViolation,
    SecurityReason,
    SecurityBoundary,
    deny_security_request,
)


def run_agentic_investigation(
    alert: dict,
    audit_file_path: str | Path | None = None,
) -> dict:
    """
    Execute a controlled agentic security investigation.

    Enforce independent authorization, bounded execution,
    sanitized security logging and persistent audit storage.
    """

    state = create_investigation_state(alert)

    selection = None

    try:
        # Separate trusted context from model-facing data.
        trusted_alert = deepcopy(alert)
        model_alert = deepcopy(trusted_alert)

        update_investigation_state(
            state,
            "selecting_tool",
            "tool_selection",
        )

        candidate = select_investigation_tool(
            model_alert,
            audit_log=state["audit_log"],
        )

        # Defensively validate the selector output structure.
        if (
            not isinstance(candidate, dict)
            or set(candidate) != {
                "tool_name",
                "parameters",
            }
        ):
            deny_security_request(
                state["audit_log"],
                SecurityReason.INVALID_SELECTION_STRUCTURE,
                SecurityBoundary.TOOL_SELECTION,
            )

        tool_name = candidate["tool_name"]
        parameters = candidate["parameters"]

        # Independently enforce the no-tool policy.
        if tool_name is None:

            if not isinstance(parameters, dict):
                deny_security_request(
                    state["audit_log"],
                    SecurityReason.INVALID_PARAMETER_CONTAINER,
                    SecurityBoundary.TOOL_SELECTION,
                )

            if parameters:
                deny_security_request(
                    state["audit_log"],
                    SecurityReason.INVALID_PARAMETER_NAMES,
                    SecurityBoundary.TOOL_SELECTION,
                )

            mandatory_investigation = (
                trusted_alert.get("alert_type")
                == "BRUTE_FORCE"
                and str(
                    trusted_alert.get("severity", "")
                ).lower() == "high"
            )

            if mandatory_investigation:
                deny_security_request(
                    state["audit_log"],
                    SecurityReason.MANDATORY_INVESTIGATION,
                    SecurityBoundary.TOOL_SELECTION,
                )

            selection = {
                "tool_name": None,
                "parameters": {},
            }

            update_investigation_state(
                state,
                "completed",
                "no_tool_selected",
            )

            return {
                "alert": alert,
                "selection": selection,
                "tool_execution": None,
                "status": "no_tool_selected",
                "investigation_state": state,
            }

        # Enforce the maximum number of tool attempts.
        if state["tool_attempts"] >= state["max_tool_calls"]:
            raise RuntimeError(
                "Investigation tool-call limit reached"
            )

        update_investigation_state(
            state,
            "executing_tool",
            "tool_execution",
        )

        # Never persist arbitrary model-generated tool names.
        safe_tool_name = (
            "lookup_login_activity"
            if isinstance(tool_name, str)
            and tool_name == "lookup_login_activity"
            else "unapproved_tool"
        )

        record_tool_attempt(
            state,
            safe_tool_name,
        )

        # Independently authorize the actual request.
        execution = execute_tool(
            tool_name=tool_name,
            parameters=parameters,
            trusted_alert=trusted_alert,
            audit_log=state["audit_log"],
        )

        record_tool_execution(
            state,
            execution,
        )

        # Publish only the independently authorized selection.
        selection = {
            "tool_name": execution["tool_name"],
            "parameters": deepcopy(
                execution["parameters"]
            ),
        }

        update_investigation_state(
            state,
            "completed",
            "investigation_complete",
        )

        return {
            "alert": alert,
            "selection": selection,
            "tool_execution": execution,
            "status": "completed",
            "investigation_state": state,
        }

    except Exception as error:

        error_record = {
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "event": "investigation_error",
            "error_type": type(error).__name__,
        }

        if isinstance(error, SecurityPolicyViolation):

            error_record["reason_code"] = (
                error.reason.value
            )

            error_record["boundary"] = (
                error.boundary.value
            )

            safe_error = (
                f"Security policy violation: "
                f"{error.reason.value}"
            )

        else:
            # Do not expose arbitrary exception messages.
            safe_error = (
                f"Investigation failed: "
                f"{type(error).__name__}"
            )

        state["audit_log"].append(error_record)

        if state["status"] not in {
            "completed",
            "failed",
        }:
            update_investigation_state(
                state,
                "failed",
                "investigation_failed",
            )

        return {
            "alert": alert,
            "selection": None,
            "tool_execution": None,
            "status": "failed",
            "error": safe_error,
            "investigation_state": state,
        }

    finally:

        if audit_file_path is not None:

            try:
                save_audit_log(
                    state,
                    audit_file_path,
                )

                state["audit_persistence"] = {
                    "status": "success",
                    "error_type": None,
                }

            except (OSError, ValueError) as error:

                state["audit_persistence"] = {
                    "status": "failed",
                    "error_type": type(error).__name__,
                }