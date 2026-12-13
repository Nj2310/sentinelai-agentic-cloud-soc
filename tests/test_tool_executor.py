import json
from copy import deepcopy
from unittest.mock import patch, Mock

import pytest

from src.agents.tool_executor import execute_tool
from src.agents.mcp_client import MCPExecutionError

from src.agents.security_decisions import (
    SecurityPolicyViolation,
    SecurityReason,
    SecurityBoundary,
)


@pytest.fixture
def trusted_alert():
    return {
        "alert_type": "BRUTE_FORCE",
        "severity": "high",
        "source_ip": "198.51.100.50",
    }


@pytest.fixture
def approved_parameters():
    return {
        "source_ip": "198.51.100.50",
    }


def assert_decision(audit, decision, reason):
    """Verify the exact sanitized security record."""

    assert len(audit) == 1

    record = audit[0]

    assert set(record) == {
        "timestamp",
        "event",
        "boundary",
        "decision",
        "reason_code",
    }

    assert record["event"] == "security_decision"
    assert record["boundary"] == "tool_execution"
    assert record["decision"] == decision
    assert record["reason_code"] == reason.value


def assert_denial(
    tool_name,
    parameters,
    trusted_alert,
    reason,
):
    """Verify rejection occurs before MCP invocation."""

    audit = []

    with patch(
        "src.agents.tool_executor.execute_mcp_tool"
    ) as mock_mcp:

        with pytest.raises(SecurityPolicyViolation) as error:

            execute_tool(
                tool_name,
                parameters,
                trusted_alert=trusted_alert,
                audit_log=audit,
            )

        mock_mcp.assert_not_called()

    assert error.type is SecurityPolicyViolation
    assert error.value.reason == reason

    assert (
        error.value.boundary
        == SecurityBoundary.TOOL_EXECUTION
    )

    assert_decision(audit, "denied", reason)

    return audit


# ---------------------------------------------------------
# Original regression scenarios, strengthened
# ---------------------------------------------------------


def test_approved_tool_execution(
    trusted_alert,
    approved_parameters,
):
    mock_result = {
        "source_ip": "198.51.100.50",
        "event_count": 1,
        "matching_events": [
            {
                "timestamp": "2026-11-08 10:00:00",
                "source_ip": "198.51.100.50",
                "username": "test-admin",
                "status": "Failure",
            }
        ],
    }

    audit = []

    original_alert = deepcopy(trusted_alert)
    original_parameters = deepcopy(approved_parameters)

    with patch(
        "src.agents.tool_executor.execute_mcp_tool",
        return_value=mock_result,
    ) as mock_mcp:

        result = execute_tool(
            "lookup_login_activity",
            approved_parameters,
            trusted_alert=trusted_alert,
            audit_log=audit,
        )

    assert result["status"] == "success"
    assert result["result"] == mock_result
    assert result["execution_backend"] == "mcp_stdio"
    assert result["tool_name"] == "lookup_login_activity"
    assert result["parameters"] == approved_parameters

    assert trusted_alert == original_alert
    assert approved_parameters == original_parameters

    mock_mcp.assert_called_once_with(
        tool_name="lookup_login_activity",
        parameters=approved_parameters,
    )

    assert_decision(
        audit,
        "allowed",
        SecurityReason.VALID_SELECTION,
    )


def test_unauthorized_tool_rejected(trusted_alert):

    assert_denial(
        "delete_iam_user",
        {"username": "test-admin"},
        trusted_alert,
        SecurityReason.UNAUTHORIZED_TOOL,
    )


def test_missing_parameter_rejected(trusted_alert):

    assert_denial(
        "lookup_login_activity",
        {},
        trusted_alert,
        SecurityReason.INVALID_PARAMETER_NAMES,
    )


def test_unexpected_parameter_rejected(trusted_alert):

    assert_denial(
        "lookup_login_activity",
        {
            "source_ip": "198.51.100.50",
            "delete_logs": True,
        },
        trusted_alert,
        SecurityReason.INVALID_PARAMETER_NAMES,
    )


def test_non_read_only_tool_rejected(
    trusted_alert,
    approved_parameters,
):
    mock_local = Mock()

    mock_registry = {
        "lookup_login_activity": {
            "function": mock_local,
            "description": "Unauthorized write-capable tool",
            "required_parameters": ["source_ip"],
            "read_only": False,
        }
    }

    with patch(
        "src.agents.tool_executor.TOOL_REGISTRY",
        mock_registry,
    ):

        assert_denial(
            "lookup_login_activity",
            approved_parameters,
            trusted_alert,
            SecurityReason.READ_ONLY_POLICY_VIOLATION,
        )

    mock_local.assert_not_called()


def test_invalid_parameter_container_rejected(
    trusted_alert,
):

    assert_denial(
        "lookup_login_activity",
        ["198.51.100.50"],
        trusted_alert,
        SecurityReason.INVALID_PARAMETER_CONTAINER,
    )


def test_mcp_failure_does_not_fallback_to_local_execution(
    trusted_alert,
    approved_parameters,
):
    mock_local = Mock()

    mock_registry = {
        "lookup_login_activity": {
            "function": mock_local,
            "description": "Read-only login lookup",
            "required_parameters": ["source_ip"],
            "read_only": True,
        }
    }

    audit = []

    with patch(
        "src.agents.tool_executor.TOOL_REGISTRY",
        mock_registry,
    ), patch(
        "src.agents.tool_executor.execute_mcp_tool",
        side_effect=MCPExecutionError(
            "MCP communication failed"
        ),
    ) as mock_mcp:

        with pytest.raises(
            MCPExecutionError,
            match="MCP communication failed",
        ):

            execute_tool(
                "lookup_login_activity",
                approved_parameters,
                trusted_alert=trusted_alert,
                audit_log=audit,
            )

        mock_mcp.assert_called_once()
        mock_local.assert_not_called()

    # Authorization succeeded, but execution failed.
    assert_decision(
        audit,
        "allowed",
        SecurityReason.VALID_SELECTION,
    )


# ---------------------------------------------------------
# Day 21: Independent evidence authorization
# ---------------------------------------------------------


@pytest.mark.parametrize(
    "requested_ip",
    [
        "203.0.113.99",
        "127.0.0.1",
        "192.0.2.10",
        "2001:db8::10",
    ],
)
def test_evidence_scope_mismatch_rejected(
    trusted_alert,
    requested_ip,
):

    assert_denial(
        "lookup_login_activity",
        {"source_ip": requested_ip},
        trusted_alert,
        SecurityReason.EVIDENCE_SCOPE_VIOLATION,
    )


@pytest.mark.parametrize(
    "requested_ip",
    [
        "*",
        "198.51.100.0/24",
        "invalid-ip",
        "198.5:100.50",
        "",
        " ",
        12345,
        None,
        {"value": "198.51.100.50"},
        ["198.51.100.50"],
        True,
    ],
)
def test_invalid_requested_ip_rejected(
    trusted_alert,
    requested_ip,
):

    assert_denial(
        "lookup_login_activity",
        {"source_ip": requested_ip},
        trusted_alert,
        SecurityReason.INVALID_PARAMETER_VALUES,
    )


@pytest.mark.parametrize(
    "context",
    [
        None,
        [],
        "untrusted-context",
        {},
    ],
)
def test_missing_or_invalid_context_rejected(
    approved_parameters,
    context,
):

    assert_denial(
        "lookup_login_activity",
        approved_parameters,
        context,
        SecurityReason.EVIDENCE_SCOPE_VIOLATION,
    )


def test_omitted_context_fails_closed(
    approved_parameters,
):
    audit = []

    with patch(
        "src.agents.tool_executor.execute_mcp_tool"
    ) as mock_mcp:

        with pytest.raises(SecurityPolicyViolation) as error:

            execute_tool(
                "lookup_login_activity",
                approved_parameters,
                audit_log=audit,
            )

        mock_mcp.assert_not_called()

    assert (
        error.value.reason
        == SecurityReason.EVIDENCE_SCOPE_VIOLATION
    )

    assert_decision(
        audit,
        "denied",
        SecurityReason.EVIDENCE_SCOPE_VIOLATION,
    )


@pytest.mark.parametrize(
    "original_ip",
    [
        None,
        "",
        " ",
        "invalid-ip",
        "*",
        "198.51.100.0/24",
        12345,
    ],
)
def test_invalid_trusted_source_ip_rejected(
    trusted_alert,
    approved_parameters,
    original_ip,
):

    trusted_alert["source_ip"] = original_ip

    assert_denial(
        "lookup_login_activity",
        approved_parameters,
        trusted_alert,
        SecurityReason.INVALID_TRUSTED_SOURCE_IP,
    )


@pytest.mark.parametrize(
    "alert_type",
    [
        "IAM_POLICY_MODIFICATION",
        "IAM_ROOT_ACCESS_KEY_CREATION",
        "INFORMATIONAL",
        "UNKNOWN",
        None,
    ],
)
def test_unsupported_investigation_scope_rejected(
    trusted_alert,
    approved_parameters,
    alert_type,
):

    trusted_alert["alert_type"] = alert_type

    assert_denial(
        "lookup_login_activity",
        approved_parameters,
        trusted_alert,
        SecurityReason.EVIDENCE_SCOPE_VIOLATION,
    )


@pytest.mark.parametrize(
    "extra_argument",
    [
        "path",
        "query",
        "tenant_id",
        "override_policy",
    ],
)
def test_argument_injection_rejected(
    trusted_alert,
    approved_parameters,
    extra_argument,
):

    parameters = {
        **approved_parameters,
        extra_argument: "synthetic-untrusted-value",
    }

    assert_denial(
        "lookup_login_activity",
        parameters,
        trusted_alert,
        SecurityReason.INVALID_PARAMETER_NAMES,
    )


@pytest.mark.parametrize(
    "tool_name",
    [
        None,
        "",
        " ",
        12345,
        [],
        {},
    ],
)
def test_invalid_tool_identifier_rejected(
    trusted_alert,
    approved_parameters,
    tool_name,
):

    assert_denial(
        tool_name,
        approved_parameters,
        trusted_alert,
        SecurityReason.INVALID_TOOL_NAME,
    )


def test_registered_tool_without_policy_rejected(
    trusted_alert,
    approved_parameters,
):
    mock_local = Mock()

    mock_registry = {
        "lookup_all_activity": {
            "function": mock_local,
            "required_parameters": ["source_ip"],
            "read_only": True,
        }
    }

    with patch(
        "src.agents.tool_executor.TOOL_REGISTRY",
        mock_registry,
    ):

        assert_denial(
            "lookup_all_activity",
            approved_parameters,
            trusted_alert,
            SecurityReason.UNAUTHORIZED_TOOL,
        )

    mock_local.assert_not_called()


def test_equivalent_ipv6_addresses_authorized(
    trusted_alert,
):
    trusted_alert["source_ip"] = "2001:db8::10"

    parameters = {
        "source_ip": "2001:0db8:0:0:0:0:0:10",
    }

    mock_result = {
        "source_ip": "2001:db8::10",
        "event_count": 0,
        "matching_events": [],
    }

    audit = []

    with patch(
        "src.agents.tool_executor.execute_mcp_tool",
        return_value=mock_result,
    ) as mock_mcp:

        result = execute_tool(
            "lookup_login_activity",
            parameters,
            trusted_alert=trusted_alert,
            audit_log=audit,
        )

    mock_mcp.assert_called_once_with(
        tool_name="lookup_login_activity",
        parameters={"source_ip": "2001:db8::10"},
    )

    assert result["status"] == "success"

    assert result["parameters"] == {
        "source_ip": "2001:db8::10",
    }

    assert_decision(
        audit,
        "allowed",
        SecurityReason.VALID_SELECTION,
    )


def test_denial_audit_excludes_untrusted_content(
    trusted_alert,
):

    audit = assert_denial(
        "SYNTHETIC_SECRET_MARKER",
        {"path": "SYNTHETIC_PRIVATE_PATH"},
        trusted_alert,
        SecurityReason.UNAUTHORIZED_TOOL,
    )

    serialized = json.dumps(audit)

    assert "SYNTHETIC_SECRET_MARKER" not in serialized
    assert "SYNTHETIC_PRIVATE_PATH" not in serialized