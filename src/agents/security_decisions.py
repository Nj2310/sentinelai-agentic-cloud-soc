from datetime import datetime, timezone
from enum import StrEnum


class SecurityDecision(StrEnum):
    """Supported application security decisions."""

    ALLOWED = "allowed"
    CORRECTED = "corrected"
    DENIED = "denied"


class SecurityReason(StrEnum):
    """Fixed, sanitized security decision reason codes."""

    VALID_SELECTION = "valid_selection"
    VALID_NO_TOOL_SELECTION = "valid_no_tool_selection"

    MANDATORY_INVESTIGATION = "mandatory_investigation"
    SOURCE_IP_MISMATCH = "source_ip_mismatch"
    INVALID_PROPOSED_SOURCE_IP = "invalid_proposed_source_ip"

    INVALID_JSON = "invalid_json"
    INVALID_SELECTION_STRUCTURE = "invalid_selection_structure"
    INVALID_TOOL_NAME = "invalid_tool_name"
    UNAUTHORIZED_TOOL = "unauthorized_tool"

    INVALID_PARAMETER_CONTAINER = "invalid_parameter_container"
    INVALID_PARAMETER_NAMES = "invalid_parameter_names"
    INVALID_PARAMETER_VALUES = "invalid_parameter_values"

    INVALID_TRUSTED_SOURCE_IP = "invalid_trusted_source_ip"
    READ_ONLY_POLICY_VIOLATION = "read_only_policy_violation"
    EVIDENCE_SCOPE_VIOLATION = "evidence_scope_violation"


class SecurityBoundary(StrEnum):
    """Application boundaries that enforce security policy."""

    TOOL_SELECTION = "tool_selection"
    TOOL_EXECUTION = "tool_execution"


class SecurityPolicyViolation(ValueError):
    """A deterministic application security policy rejection."""

    def __init__(
        self,
        reason: SecurityReason,
        boundary: SecurityBoundary,
    ):
        self.reason = SecurityReason(reason)
        self.boundary = SecurityBoundary(boundary)

        super().__init__(
            f"Security policy violation: {self.reason.value}"
        )


def build_security_decision(
    decision: SecurityDecision,
    reason: SecurityReason,
    boundary: SecurityBoundary,
) -> dict:
    """
    Build a sanitized security audit record.

    Only predefined decision values, reason codes,
    boundary identifiers, and timestamps are recorded.

    Raw prompts, model responses, tool arguments,
    credentials, and arbitrary exception messages
    are intentionally excluded.
    """

    decision = SecurityDecision(decision)
    reason = SecurityReason(reason)
    boundary = SecurityBoundary(boundary)

    return {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "event": "security_decision",
        "boundary": boundary.value,
        "decision": decision.value,
        "reason_code": reason.value,
    }


def record_security_decision(
    audit_log: list | None,
    decision: SecurityDecision,
    reason: SecurityReason,
    boundary: SecurityBoundary,
) -> dict:
    """
    Create a security decision record and optionally
    append it to an investigation audit log.
    """

    if audit_log is not None and not isinstance(
        audit_log, list
    ):
        raise TypeError("Audit log must be a list")

    record = build_security_decision(
        decision=decision,
        reason=reason,
        boundary=boundary,
    )

    if audit_log is not None:
        audit_log.append(record)

    return record


def deny_security_request(
    audit_log: list | None,
    reason: SecurityReason,
    boundary: SecurityBoundary,
) -> None:
    """
    Record a sanitized denial before rejecting
    an unauthorized or invalid request.
    """

    record_security_decision(
        audit_log=audit_log,
        decision=SecurityDecision.DENIED,
        reason=reason,
        boundary=boundary,
    )

    raise SecurityPolicyViolation(
        reason=reason,
        boundary=boundary,
    )