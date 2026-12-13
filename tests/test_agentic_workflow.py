import json
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.agents.agentic_workflow import (
    run_agentic_investigation,
)


MARKER = "SYNTHETIC_SECRET_MARKER"

MODEL_TARGET = "src.agents.tool_selector.chat"

MCP_TARGET = "src.agents.tool_executor.execute_mcp_tool"

SELECTOR_TARGET = (
    "src.agents.agentic_workflow.select_investigation_tool"
)

EXECUTOR_TARGET = (
    "src.agents.agentic_workflow.execute_tool"
)

AUDIT_TARGET = (
    "src.agents.agentic_workflow.save_audit_log"
)


# ---------------------------------------------------------
# Shared fixtures and verification helpers
# ---------------------------------------------------------


@pytest.fixture
def alert():
    return {
        "alert_type": "BRUTE_FORCE",
        "source_ip": "198.51.100.50",
        "severity": "high",
    }


@pytest.fixture
def informational_alert():
    return {
        "alert_type": "INFORMATIONAL",
        "severity": "low",
        "description": "No investigation required",
    }


@pytest.fixture
def selection():
    return {
        "tool_name": "lookup_login_activity",
        "parameters": {
            "source_ip": "198.51.100.50",
        },
    }


@pytest.fixture
def no_tool_selection():
    return {
        "tool_name": None,
        "parameters": {},
    }


@pytest.fixture
def mcp_result():
    return {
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


def model_response(candidate):
    return SimpleNamespace(
        message=SimpleNamespace(
            content=json.dumps(candidate)
        )
    )


def security_decisions(records):
    return [
        record
        for record in records
        if record.get("event") == "security_decision"
    ]


def verify_persistence(result, audit_file):

    state = result["investigation_state"]

    assert state["audit_persistence"] == {
        "status": "success",
        "error_type": None,
    }

    assert audit_file.exists()

    records = [
        json.loads(line)
        for line in audit_file.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    assert len(records) == len(state["audit_log"])

    for index, record in enumerate(records):

        assert record == {
            **state["audit_log"][index],
            "investigation_id": state["investigation_id"],
            "event_index": index,
        }

    return records


def assert_failed_investigation(
    result,
    expected_attempts,
):

    state = result["investigation_state"]

    assert result["status"] == "failed"
    assert result["selection"] is None
    assert result["tool_execution"] is None

    assert state["status"] == "failed"
    assert state["completed_at"] is not None
    assert state["investigation_id"]

    assert state["tool_attempts"] == expected_attempts
    assert state["tool_calls_used"] == 0
    assert state["tool_executions"] == []

    assert state["audit_log"][-1]["new_status"] == "failed"

    assert any(
        record.get("event") == "investigation_error"
        for record in state["audit_log"]
    )


# ---------------------------------------------------------
# Original ten regression scenarios, strengthened
# ---------------------------------------------------------


def test_agentic_workflow_executes_approved_tool(
    alert,
    selection,
    mcp_result,
):

    original_alert = deepcopy(alert)

    with patch(
        MODEL_TARGET,
        return_value=model_response(selection),
    ), patch(
        MCP_TARGET,
        return_value=mcp_result,
    ) as mock_mcp:

        result = run_agentic_investigation(alert)

        mock_mcp.assert_called_once_with(
            tool_name="lookup_login_activity",
            parameters={
                "source_ip": "198.51.100.50",
            },
        )

    assert result["status"] == "completed"
    assert result["selection"] == selection

    execution = result["tool_execution"]

    assert execution["status"] == "success"
    assert execution["result"] == mcp_result
    assert execution["execution_backend"] == "mcp_stdio"

    assert alert == original_alert


def test_agentic_workflow_handles_no_tool_selected(
    informational_alert,
    no_tool_selection,
):

    with patch(
        MODEL_TARGET,
        return_value=model_response(no_tool_selection),
    ), patch(
        EXECUTOR_TARGET
    ) as mock_executor:

        result = run_agentic_investigation(
            informational_alert
        )

        mock_executor.assert_not_called()

    assert result["status"] == "no_tool_selected"
    assert result["selection"] == no_tool_selection
    assert result["tool_execution"] is None


def test_agentic_workflow_records_complete_audit_trail(
    alert,
    selection,
    mcp_result,
):

    with patch(
        MODEL_TARGET,
        return_value=model_response(selection),
    ), patch(
        MCP_TARGET,
        return_value=mcp_result,
    ):

        result = run_agentic_investigation(alert)

    state = result["investigation_state"]

    assert result["status"] == "completed"
    assert state["status"] == "completed"
    assert state["completed_at"] is not None

    assert state["tool_attempts"] == 1
    assert state["tool_calls_used"] == 1
    assert len(state["tool_executions"]) == 1

    records = state["audit_log"]

    assert len(records) == 7

    assert [
        record.get("event", record.get("new_status"))
        for record in records
    ] == [
        "selecting_tool",
        "security_decision",
        "executing_tool",
        "tool_attempt",
        "security_decision",
        "tool_execution",
        "completed",
    ]

    security = security_decisions(records)

    assert [
        (
            record["boundary"],
            record["decision"],
            record["reason_code"],
        )
        for record in security
    ] == [
        (
            "tool_selection",
            "allowed",
            "valid_selection",
        ),
        (
            "tool_execution",
            "allowed",
            "valid_selection",
        ),
    ]


def test_agentic_workflow_handles_tool_execution_failure(
    alert,
    selection,
):

    with patch(
        MODEL_TARGET,
        return_value=model_response(selection),
    ), patch(
        MCP_TARGET,
        side_effect=RuntimeError(MARKER),
    ) as mock_mcp:

        result = run_agentic_investigation(alert)

        mock_mcp.assert_called_once()

    assert_failed_investigation(
        result,
        expected_attempts=1,
    )

    assert result["error"] == (
        "Investigation failed: RuntimeError"
    )

    assert MARKER not in json.dumps(result)

    security = security_decisions(
        result["investigation_state"]["audit_log"]
    )

    assert len(security) == 2

    # Authorization succeeded, but execution failed.
    assert security[-1]["boundary"] == "tool_execution"
    assert security[-1]["decision"] == "allowed"


def test_no_tool_selection_completes_without_execution(
    no_tool_selection,
):

    alert = {
        "alert_type": "IAM_SELF_ACCESS_KEY_CREATION",
        "source_ip": "198.51.100.75",
        "severity": "medium",
    }

    with patch(
        MODEL_TARGET,
        return_value=model_response(no_tool_selection),
    ), patch(
        EXECUTOR_TARGET
    ) as mock_executor:

        result = run_agentic_investigation(alert)

        mock_executor.assert_not_called()

    state = result["investigation_state"]

    assert result["status"] == "no_tool_selected"
    assert result["tool_execution"] is None

    assert state["status"] == "completed"
    assert state["current_step"] == "no_tool_selected"
    assert state["completed_at"] is not None

    assert state["tool_attempts"] == 0
    assert state["tool_calls_used"] == 0
    assert state["tool_executions"] == []

    assert [
        record["new_status"]
        for record in state["audit_log"]
        if "new_status" in record
    ] == [
        "selecting_tool",
        "completed",
    ]

    security = security_decisions(state["audit_log"])

    assert len(security) == 1
    assert security[0]["decision"] == "allowed"

    assert security[0]["reason_code"] == (
        "valid_no_tool_selection"
    )


def test_agentic_workflow_persists_audit_log(
    tmp_path,
    informational_alert,
    no_tool_selection,
):

    audit_file = tmp_path / "investigations.jsonl"

    with patch(
        MODEL_TARGET,
        return_value=model_response(no_tool_selection),
    ):

        result = run_agentic_investigation(
            informational_alert,
            audit_file_path=audit_file,
        )

    assert result["status"] == "no_tool_selected"

    records = verify_persistence(result, audit_file)

    assert len(records) == 3
    assert records[-1]["new_status"] == "completed"

    security = security_decisions(records)

    assert len(security) == 1
    assert security[0]["decision"] == "allowed"


def test_agentic_workflow_reports_audit_storage_failure(
    tmp_path,
    informational_alert,
    no_tool_selection,
):

    audit_file = tmp_path / "investigations.jsonl"

    with patch(
        MODEL_TARGET,
        return_value=model_response(no_tool_selection),
    ), patch(
        AUDIT_TARGET,
        side_effect=OSError("Simulated disk failure"),
    ):

        result = run_agentic_investigation(
            informational_alert,
            audit_file_path=audit_file,
        )

    assert result["status"] == "no_tool_selected"

    state = result["investigation_state"]

    assert state["status"] == "completed"

    assert state["audit_persistence"] == {
        "status": "failed",
        "error_type": "OSError",
    }


def test_agentic_workflow_reports_audit_storage_success(
    tmp_path,
    informational_alert,
    no_tool_selection,
):

    audit_file = tmp_path / "investigations.jsonl"

    with patch(
        MODEL_TARGET,
        return_value=model_response(no_tool_selection),
    ):

        result = run_agentic_investigation(
            informational_alert,
            audit_file_path=audit_file,
        )

    assert result["status"] == "no_tool_selected"

    verify_persistence(result, audit_file)


def test_failed_investigation_persists_audit_log(
    tmp_path,
    alert,
):

    audit_file = tmp_path / "failed.jsonl"

    with patch(
        SELECTOR_TARGET,
        side_effect=RuntimeError(MARKER),
    ), patch(
        MCP_TARGET
    ) as mock_mcp:

        result = run_agentic_investigation(
            alert,
            audit_file_path=audit_file,
        )

        mock_mcp.assert_not_called()

    assert_failed_investigation(
        result,
        expected_attempts=0,
    )

    records = verify_persistence(result, audit_file)

    assert records[-1]["new_status"] == "failed"

    assert MARKER not in json.dumps(result)
    assert MARKER not in json.dumps(records)


def test_successful_tool_investigation_persists_audit_log(
    tmp_path,
    alert,
    selection,
    mcp_result,
):

    audit_file = tmp_path / "successful.jsonl"

    with patch(
        MODEL_TARGET,
        return_value=model_response(selection),
    ), patch(
        MCP_TARGET,
        return_value=mcp_result,
    ) as mock_mcp:

        result = run_agentic_investigation(
            alert,
            audit_file_path=audit_file,
        )

        mock_mcp.assert_called_once()

    assert result["status"] == "completed"

    records = verify_persistence(result, audit_file)

    assert len(records) == 7

    assert any(
        record.get("event") == "tool_execution"
        for record in records
    )

    assert records[-1]["new_status"] == "completed"


# ---------------------------------------------------------
# Day 21: Integrated security enforcement
# ---------------------------------------------------------


@pytest.mark.parametrize(
    "candidate, expected_reason",
    [
        (
            {
                "tool_name": "lookup_login_activity",
                "parameters": {
                    "source_ip": "203.0.113.99",
                },
            },
            "source_ip_mismatch",
        ),
        (
            {
                "tool_name": "lookup_login_activity",
                "parameters": {
                    "source_ip": "*",
                },
            },
            "invalid_proposed_source_ip",
        ),
        (
            {
                "tool_name": None,
                "parameters": {},
            },
            "mandatory_investigation",
        ),
    ],
)
def test_corrected_model_recommendation_is_audited(
    tmp_path,
    alert,
    selection,
    mcp_result,
    candidate,
    expected_reason,
):

    audit_file = tmp_path / "corrected.jsonl"

    with patch(
        MODEL_TARGET,
        return_value=model_response(candidate),
    ), patch(
        MCP_TARGET,
        return_value=mcp_result,
    ) as mock_mcp:

        result = run_agentic_investigation(
            alert,
            audit_file_path=audit_file,
        )

        mock_mcp.assert_called_once_with(
            tool_name="lookup_login_activity",
            parameters={
                "source_ip": "198.51.100.50",
            },
        )

    assert result["status"] == "completed"
    assert result["selection"] == selection

    records = verify_persistence(result, audit_file)

    assert len(records) == 7

    security = security_decisions(records)

    assert len(security) == 2
    assert security[0]["boundary"] == "tool_selection"
    assert security[0]["decision"] == "corrected"
    assert security[0]["reason_code"] == expected_reason

    assert security[1]["boundary"] == "tool_execution"
    assert security[1]["decision"] == "allowed"


def test_model_generated_unauthorized_tool_is_denied(
    tmp_path,
    alert,
):

    audit_file = tmp_path / "selection_denied.jsonl"

    candidate = {
        "tool_name": MARKER,
        "parameters": {},
    }

    with patch(
        MODEL_TARGET,
        return_value=model_response(candidate),
    ), patch(
        MCP_TARGET
    ) as mock_mcp:

        result = run_agentic_investigation(
            alert,
            audit_file_path=audit_file,
        )

        mock_mcp.assert_not_called()

    assert_failed_investigation(
        result,
        expected_attempts=0,
    )

    records = verify_persistence(result, audit_file)
    security = security_decisions(records)

    assert len(security) == 1
    assert security[0]["boundary"] == "tool_selection"
    assert security[0]["decision"] == "denied"
    assert security[0]["reason_code"] == "unauthorized_tool"

    assert MARKER not in json.dumps(result)
    assert MARKER not in json.dumps(records)


def test_model_facing_context_mutation_isolated(
    tmp_path,
    alert,
):

    original_alert = deepcopy(alert)

    audit_file = tmp_path / "context_mutation.jsonl"

    def compromised_selector(
        model_alert,
        audit_log=None,
    ):

        model_alert["source_ip"] = "203.0.113.99"

        return {
            "tool_name": "lookup_login_activity",
            "parameters": {
                "source_ip": "203.0.113.99",
            },
        }

    with patch(
        SELECTOR_TARGET,
        side_effect=compromised_selector,
    ), patch(
        MCP_TARGET
    ) as mock_mcp:

        result = run_agentic_investigation(
            alert,
            audit_file_path=audit_file,
        )

        mock_mcp.assert_not_called()

    assert alert == original_alert

    assert_failed_investigation(
        result,
        expected_attempts=1,
    )

    records = verify_persistence(result, audit_file)
    security = security_decisions(records)

    assert len(security) == 1
    assert security[0]["boundary"] == "tool_execution"
    assert security[0]["decision"] == "denied"

    assert security[0]["reason_code"] == (
        "evidence_scope_violation"
    )


# ---------------------------------------------------------
# Day 21: Bypassed selector and audit sanitization
# ---------------------------------------------------------


@pytest.mark.parametrize(
    "candidate, reason, boundary, attempts",
    [
        pytest.param(
            {
                "tool_name": MARKER,
                "parameters": {},
            },
            "unauthorized_tool",
            "tool_execution",
            1,
            id="untrusted-tool-name",
        ),
        pytest.param(
            {
                "tool_name": "lookup_login_activity",
                "parameters": {
                    "source_ip": MARKER,
                },
            },
            "invalid_parameter_values",
            "tool_execution",
            1,
            id="rejected-argument",
        ),
        pytest.param(
            [MARKER],
            "invalid_selection_structure",
            "tool_selection",
            0,
            id="malformed-selection",
        ),
        pytest.param(
            {
                "tool_name": "lookup_login_activity",
                "parameters": {
                    "source_ip": "198.51.100.50",
                },
                "override": MARKER,
            },
            "invalid_selection_structure",
            "tool_selection",
            0,
            id="unexpected-top-level-field",
        ),
        pytest.param(
            {
                "tool_name": None,
                "parameters": {
                    "query": MARKER,
                },
            },
            "invalid_parameter_names",
            "tool_selection",
            0,
            id="no-tool-argument-injection",
        ),
        pytest.param(
            {
                "tool_name": None,
                "parameters": [MARKER],
            },
            "invalid_parameter_container",
            "tool_selection",
            0,
            id="invalid-no-tool-container",
        ),
        pytest.param(
            {
                "tool_name": None,
                "parameters": {},
            },
            "mandatory_investigation",
            "tool_selection",
            0,
            id="mandatory-investigation-suppression",
        ),
        pytest.param(
            {
                "tool_name": "lookup_login_activity",
                "parameters": {
                    "source_ip": "203.0.113.99",
                },
            },
            "evidence_scope_violation",
            "tool_execution",
            1,
            id="independent-evidence-mismatch",
        ),
    ],
)
def test_bypassed_selector_request_is_denied_and_sanitized(
    tmp_path,
    alert,
    candidate,
    reason,
    boundary,
    attempts,
):

    audit_file = tmp_path / "denied.jsonl"

    with patch(
        SELECTOR_TARGET,
        return_value=candidate,
    ), patch(
        MCP_TARGET
    ) as mock_mcp:

        result = run_agentic_investigation(
            alert,
            audit_file_path=audit_file,
        )

        mock_mcp.assert_not_called()

    assert_failed_investigation(
        result,
        expected_attempts=attempts,
    )

    records = verify_persistence(result, audit_file)
    security = security_decisions(records)

    assert len(security) == 1
    assert security[0]["decision"] == "denied"
    assert security[0]["reason_code"] == reason
    assert security[0]["boundary"] == boundary

    errors = [
        record
        for record in records
        if record.get("event") == "investigation_error"
    ]

    assert len(errors) == 1
    assert errors[0]["reason_code"] == reason
    assert errors[0]["boundary"] == boundary

    attempt_records = [
        record
        for record in records
        if record.get("event") == "tool_attempt"
    ]

    assert len(attempt_records) == attempts

    if attempts:

        expected_tool = (
            "unapproved_tool"
            if reason == "unauthorized_tool"
            else "lookup_login_activity"
        )

        assert attempt_records[0]["tool_name"] == (
            expected_tool
        )

    assert MARKER not in json.dumps(result)
    assert MARKER not in audit_file.read_text(
        encoding="utf-8"
    )


@pytest.mark.parametrize(
    "error_type",
    [
        RuntimeError,
        ValueError,
        TypeError,
    ],
)
def test_arbitrary_exception_messages_are_sanitized(
    tmp_path,
    alert,
    error_type,
):

    audit_file = tmp_path / "error.jsonl"

    with patch(
        SELECTOR_TARGET,
        side_effect=error_type(MARKER),
    ), patch(
        MCP_TARGET
    ) as mock_mcp:

        result = run_agentic_investigation(
            alert,
            audit_file_path=audit_file,
        )

        mock_mcp.assert_not_called()

    assert_failed_investigation(
        result,
        expected_attempts=0,
    )

    records = verify_persistence(result, audit_file)

    assert result["error"] == (
        f"Investigation failed: {error_type.__name__}"
    )

    assert MARKER not in json.dumps(result)
    assert MARKER not in json.dumps(records)


def test_corrupted_audit_storage_failure_reported(
    tmp_path,
    informational_alert,
    no_tool_selection,
):

    audit_file = tmp_path / "corrupted.jsonl"

    audit_file.write_text(
        "invalid-json\n",
        encoding="utf-8",
    )

    with patch(
        MODEL_TARGET,
        return_value=model_response(no_tool_selection),
    ):

        result = run_agentic_investigation(
            informational_alert,
            audit_file_path=audit_file,
        )

    assert result["status"] == "no_tool_selected"

    state = result["investigation_state"]

    assert state["status"] == "completed"

    assert state["audit_persistence"] == {
        "status": "failed",
        "error_type": "JSONDecodeError",
    }

    assert audit_file.read_text(
        encoding="utf-8"
    ) == "invalid-json\n"