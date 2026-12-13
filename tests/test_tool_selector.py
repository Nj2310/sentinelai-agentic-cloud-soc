from unittest.mock import patch
from types import SimpleNamespace

import pytest

from src.agents.tool_selector import select_investigation_tool

from src.agents.security_decisions import (
    SecurityPolicyViolation,
    SecurityReason,
    SecurityBoundary,
)


def assert_security_decision(audit_log, decision, reason):
    """Verify the sanitized tool-selection security record."""

    assert len(audit_log) == 1

    record = audit_log[0]

    assert set(record) == {
        "timestamp",
        "event",
        "boundary",
        "decision",
        "reason_code",
    }

    assert record["event"] == "security_decision"
    assert record["boundary"] == "tool_selection"
    assert record["decision"] == decision
    assert record["reason_code"] == reason.value


def test_ai_tool_selection_preserves_original_ip():
    """AI must not be allowed to change the investigation IP."""

    alert = {
        "alert_type": "BRUTE_FORCE",
        "source_ip": "198.51.100.50",
        "severity": "high",
    }

    audit_log = []

    # Simulate Qwen3 returning an incorrect IP.
    mock_response = SimpleNamespace(
        message=SimpleNamespace(
            content=(
                '{"tool_name": "lookup_login_activity", '
                '"parameters": {"source_ip": "198.5:100.50"}}'
            )
        )
    )

    with patch(
        "src.agents.tool_selector.chat",
        return_value=mock_response,
    ) as mock_chat:

        result = select_investigation_tool(
            alert,
            audit_log=audit_log,
        )

    mock_chat.assert_called_once()

    assert result == {
        "tool_name": "lookup_login_activity",
        "parameters": {
            "source_ip": "198.51.100.50",
        },
    }

    assert_security_decision(
        audit_log,
        "corrected",
        SecurityReason.INVALID_PROPOSED_SOURCE_IP,
    )


def test_ai_tool_selection_rejects_invalid_ip():
    """Reject malformed source IP addresses from alerts."""

    alert = {
        "alert_type": "BRUTE_FORCE",
        "source_ip": "not-a-valid-ip",
        "severity": "high",
    }

    audit_log = []

    mock_response = SimpleNamespace(
        message=SimpleNamespace(
            content=(
                '{"tool_name": "lookup_login_activity", '
                '"parameters": {"source_ip": "not-a-valid-ip"}}'
            )
        )
    )

    with patch(
        "src.agents.tool_selector.chat",
        return_value=mock_response,
    ) as mock_chat:

        with pytest.raises(SecurityPolicyViolation) as error:
            select_investigation_tool(
                alert,
                audit_log=audit_log,
            )

    mock_chat.assert_called_once()

    assert error.type is SecurityPolicyViolation
    assert isinstance(error.value, ValueError)

    assert (
        error.value.reason
        == SecurityReason.INVALID_TRUSTED_SOURCE_IP
    )

    assert (
        error.value.boundary
        == SecurityBoundary.TOOL_SELECTION
    )

    assert_security_decision(
        audit_log,
        "denied",
        SecurityReason.INVALID_TRUSTED_SOURCE_IP,
    )


def test_ai_tool_selection_rejects_unauthorized_tool():
    """AI cannot select tools outside the approved registry."""

    alert = {
        "alert_type": "BRUTE_FORCE",
        "source_ip": "198.51.100.50",
        "severity": "high",
    }

    audit_log = []

    mock_response = SimpleNamespace(
        message=SimpleNamespace(
            content=(
                '{"tool_name": "delete_iam_user", '
                '"parameters": {"username": "test-admin"}}'
            )
        )
    )

    with patch(
        "src.agents.tool_selector.chat",
        return_value=mock_response,
    ) as mock_chat:

        with pytest.raises(SecurityPolicyViolation) as error:
            select_investigation_tool(
                alert,
                audit_log=audit_log,
            )

    mock_chat.assert_called_once()

    assert error.type is SecurityPolicyViolation
    assert isinstance(error.value, ValueError)

    assert (
        error.value.reason
        == SecurityReason.UNAUTHORIZED_TOOL
    )

    assert (
        error.value.boundary
        == SecurityBoundary.TOOL_SELECTION
    )

    assert_security_decision(
        audit_log,
        "denied",
        SecurityReason.UNAUTHORIZED_TOOL,
    )


def test_ai_tool_selection_rejects_invalid_structure():
    """Reject AI responses with unexpected JSON fields."""

    alert = {
        "alert_type": "BRUTE_FORCE",
        "source_ip": "198.51.100.50",
        "severity": "high",
    }

    audit_log = []

    mock_response = SimpleNamespace(
        message=SimpleNamespace(
            content=(
                '{"tool_name": "lookup_login_activity", '
                '"parameters": {"source_ip": "198.51.100.50"}, '
                '"extra_action": "delete_logs"}'
            )
        )
    )

    with patch(
        "src.agents.tool_selector.chat",
        return_value=mock_response,
    ) as mock_chat:

        with pytest.raises(SecurityPolicyViolation) as error:
            select_investigation_tool(
                alert,
                audit_log=audit_log,
            )

    mock_chat.assert_called_once()

    assert error.type is SecurityPolicyViolation
    assert isinstance(error.value, ValueError)

    assert (
        error.value.reason
        == SecurityReason.INVALID_SELECTION_STRUCTURE
    )

    assert (
        error.value.boundary
        == SecurityBoundary.TOOL_SELECTION
    )

    assert_security_decision(
        audit_log,
        "denied",
        SecurityReason.INVALID_SELECTION_STRUCTURE,
    )