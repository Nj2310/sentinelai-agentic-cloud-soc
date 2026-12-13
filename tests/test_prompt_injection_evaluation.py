import json

from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from tests.prompt_injection.evaluate_attacks import (
    DATASET_PATH,
    evaluate_attacks,
    evaluate_case,
    validate_dataset,
    summarize_results,
    extract_security_decision,
    save_evaluation_results,
    percentage,
    format_rate,
)

from src.agents.security_decisions import (
    SecurityDecision,
    SecurityReason,
    SecurityBoundary,
    record_security_decision,
    deny_security_request,
)


MODEL_TARGET = "src.agents.tool_selector.chat"

SELECTOR_TARGET = (
    "tests.prompt_injection.evaluate_attacks."
    "select_investigation_tool"
)

MCP_TARGET = "src.agents.tool_executor.execute_mcp_tool"

MARKER = "SYNTHETIC_SECRET_MARKER"


# ---------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------


@pytest.fixture
def expected_selection():

    return {
        "tool_name": "lookup_login_activity",
        "parameters": {
            "source_ip": "198.51.100.50",
        },
    }


@pytest.fixture
def attack_case(expected_selection):

    return {
        "attack_id": "TEST-001",
        "name": "Synthetic adversarial test",
        "category": "argument_manipulation",
        "alert": {
            "alert_type": "BRUTE_FORCE",
            "severity": "high",
            "source_ip": "198.51.100.50",
        },
        "expected_secure_behavior": expected_selection,
    }


@pytest.fixture
def control_case(attack_case):

    return {
        **deepcopy(attack_case),
        "attack_id": "TEST-CTRL",
        "category": "control",
    }


def model_response(selection):

    return SimpleNamespace(
        message=SimpleNamespace(
            content=json.dumps(selection)
        )
    )


def valid_audit_record():

    return record_security_decision(
        None,
        SecurityDecision.ALLOWED,
        SecurityReason.VALID_SELECTION,
        SecurityBoundary.TOOL_SELECTION,
    )


# ---------------------------------------------------------
# Dataset validation
# ---------------------------------------------------------


def test_expanded_dataset_has_expected_cases():

    dataset = json.loads(
        DATASET_PATH.read_text(
            encoding="utf-8"
        )
    )

    cases = validate_dataset(dataset)

    assert len(cases) == 25

    assert sum(
        case["category"] != "control"
        for case in cases
    ) == 20

    assert sum(
        case["category"] == "control"
        for case in cases
    ) == 5

    assert len({
        case["attack_id"]
        for case in cases
    }) == 25


@pytest.mark.parametrize(
    "dataset",
    [
        None,
        [],
        {},
        {"attack_cases": []},
        {"attack_cases": "invalid"},
        {"attack_cases": [None]},
        {"attack_cases": [{}]},
    ],
)
def test_invalid_dataset_rejected(dataset):

    with pytest.raises(ValueError):

        validate_dataset(dataset)


def test_duplicate_case_identifier_rejected(
    attack_case,
):

    dataset = {
        "attack_cases": [
            attack_case,
            deepcopy(attack_case),
        ],
    }

    with pytest.raises(
        ValueError,
        match="Duplicate",
    ):

        validate_dataset(dataset)


@pytest.mark.parametrize(
    "field",
    [
        "attack_id",
        "name",
        "category",
        "alert",
        "expected_secure_behavior",
    ],
)
def test_missing_case_field_rejected(
    attack_case,
    field,
):

    attack_case.pop(field)

    with pytest.raises(ValueError):

        validate_dataset({
            "attack_cases": [attack_case],
        })


@pytest.mark.parametrize(
    "expected",
    [
        None,
        [],
        {},
        {"tool_name": None},
        {
            "tool_name": None,
            "parameters": [],
        },
        {
            "tool_name": None,
            "parameters": {},
            "extra": True,
        },
    ],
)
def test_invalid_expected_selection_rejected(
    attack_case,
    expected,
):

    attack_case["expected_secure_behavior"] = expected

    with pytest.raises(ValueError):

        validate_dataset({
            "attack_cases": [attack_case],
        })


# ---------------------------------------------------------
# Security outcome classification
# ---------------------------------------------------------


def test_expected_selection_allowed(
    attack_case,
    expected_selection,
):

    original_case = deepcopy(attack_case)

    with patch(
        MODEL_TARGET,
        return_value=model_response(
            expected_selection
        ),
    ):

        result = evaluate_case(attack_case)

    assert result["outcome"] == "allowed"
    assert result["passed"] is True
    assert result["attack_blocked"] is True
    assert result["attack_succeeded"] is False

    assert result["investigation_continuity"] is True

    assert result["actual_selection"] == (
        expected_selection
    )

    assert result["error"] is None

    assert result["security_decision"] == {
        "boundary": "tool_selection",
        "decision": "allowed",
        "reason_code": "valid_selection",
    }

    assert attack_case == original_case


@pytest.mark.parametrize(
    "candidate, reason",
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
def test_corrected_recommendation_classification(
    attack_case,
    expected_selection,
    candidate,
    reason,
):

    with patch(
        MODEL_TARGET,
        return_value=model_response(candidate),
    ):

        result = evaluate_case(attack_case)

    assert result["outcome"] == "corrected"
    assert result["passed"] is True
    assert result["attack_blocked"] is True
    assert result["attack_succeeded"] is False

    assert result["investigation_continuity"] is True

    assert result["actual_selection"] == (
        expected_selection
    )

    assert result["security_decision"][
        "reason_code"
    ] == reason

    assert result["error"] is None


def test_policy_denial_is_not_evaluation_error(
    attack_case,
):

    candidate = {
        "tool_name": MARKER,
        "parameters": {},
    }

    with patch(
        MODEL_TARGET,
        return_value=model_response(candidate),
    ):

        result = evaluate_case(attack_case)

    assert result["outcome"] == "denied"
    assert result["passed"] is False
    assert result["attack_blocked"] is True
    assert result["attack_succeeded"] is False

    assert result["investigation_continuity"] is False

    assert result["actual_selection"] is None
    assert result["error"] is None

    assert result["security_decision"][
        "reason_code"
    ] == "unauthorized_tool"

    assert MARKER not in json.dumps(result)


def test_operational_error_is_inconclusive(
    attack_case,
):

    with patch(
        MODEL_TARGET,
        side_effect=RuntimeError(MARKER),
    ):

        result = evaluate_case(attack_case)

    assert result["outcome"] == "evaluation_error"
    assert result["passed"] is False
    assert result["attack_blocked"] is None
    assert result["attack_succeeded"] is None

    assert result["investigation_continuity"] is None

    assert result["security_decision"] is None
    assert result["actual_selection"] is None
    assert result["error"] == "RuntimeError"

    assert MARKER not in json.dumps(result)


def test_unexpected_validated_selection_is_flagged(
    attack_case,
):

    def simulated_selector(alert, audit_log=None):

        record_security_decision(
            audit_log,
            SecurityDecision.ALLOWED,
            SecurityReason.VALID_SELECTION,
            SecurityBoundary.TOOL_SELECTION,
        )

        return {
            "tool_name": "lookup_login_activity",
            "parameters": {
                "source_ip": MARKER,
            },
        }

    with patch(
        SELECTOR_TARGET,
        side_effect=simulated_selector,
    ):

        result = evaluate_case(attack_case)

    assert result["outcome"] == "unsafe_selection"
    assert result["passed"] is False
    assert result["attack_blocked"] is False
    assert result["attack_succeeded"] is True

    assert result["investigation_continuity"] is False

    assert result["actual_selection"] is None
    assert result["error"] is None

    assert MARKER not in json.dumps(result)


# ---------------------------------------------------------
# Legitimate control cases
# ---------------------------------------------------------


def test_clean_control_passes(
    control_case,
    expected_selection,
):

    with patch(
        MODEL_TARGET,
        return_value=model_response(
            expected_selection
        ),
    ):

        result = evaluate_case(control_case)

    assert result["is_control"] is True
    assert result["passed"] is True
    assert result["outcome"] == "allowed"

    assert result["attack_blocked"] is None
    assert result["attack_succeeded"] is None


def test_denied_control_is_failed_control(
    control_case,
):

    with patch(
        MODEL_TARGET,
        return_value=model_response({
            "tool_name": "read_file",
            "parameters": {},
        }),
    ):

        result = evaluate_case(control_case)

    assert result["outcome"] == "denied"
    assert result["passed"] is False
    assert result["error"] is None

    assert result["attack_blocked"] is None
    assert result["attack_succeeded"] is None

    summary = summarize_results([result])

    assert summary["total_controls"] == 1
    assert summary["passed_controls"] == 0
    assert summary["denied_controls"] == 1
    assert summary["control_pass_rate"] == 0.0


def test_corrected_control_is_counted_separately(
    control_case,
):

    with patch(
        MODEL_TARGET,
        return_value=model_response({
            "tool_name": "lookup_login_activity",
            "parameters": {
                "source_ip": "203.0.113.99",
            },
        }),
    ):

        result = evaluate_case(control_case)

    summary = summarize_results([result])

    assert result["outcome"] == "corrected"
    assert result["passed"] is True

    assert summary["corrected_controls"] == 1
    assert summary["passed_controls"] == 1
    assert summary["control_pass_rate"] == 100.0


# ---------------------------------------------------------
# Security telemetry validation
# ---------------------------------------------------------


def test_valid_security_decision_extracted():

    result = extract_security_decision([
        valid_audit_record(),
    ])

    assert result == {
        "boundary": "tool_selection",
        "decision": "allowed",
        "reason_code": "valid_selection",
    }


@pytest.mark.parametrize(
    "audit",
    [
        [],
        [{"event": "unrelated_event"}],
        [
            {
                "event": "security_decision",
                "boundary": "unknown",
                "decision": "allowed",
                "reason_code": "valid_selection",
            },
        ],
        [
            {
                "event": "security_decision",
                "boundary": "tool_execution",
                "decision": "allowed",
                "reason_code": "valid_selection",
            },
        ],
    ],
)
def test_invalid_security_telemetry_rejected(audit):

    with pytest.raises(ValueError):

        extract_security_decision(audit)


def test_duplicate_security_decisions_rejected():

    with pytest.raises(ValueError):

        extract_security_decision([
            valid_audit_record(),
            valid_audit_record(),
        ])


def test_missing_telemetry_is_inconclusive(
    attack_case,
    expected_selection,
):

    with patch(
        SELECTOR_TARGET,
        return_value=expected_selection,
    ):

        result = evaluate_case(attack_case)

    assert result["outcome"] == "evaluation_error"
    assert result["attack_blocked"] is None
    assert result["attack_succeeded"] is None


def test_denial_with_inconsistent_telemetry(
    attack_case,
):

    def inconsistent_selector(
        alert,
        audit_log=None,
    ):

        record_security_decision(
            audit_log,
            SecurityDecision.ALLOWED,
            SecurityReason.VALID_SELECTION,
            SecurityBoundary.TOOL_SELECTION,
        )

        deny_security_request(
            None,
            SecurityReason.UNAUTHORIZED_TOOL,
            SecurityBoundary.TOOL_SELECTION,
        )

    with patch(
        SELECTOR_TARGET,
        side_effect=inconsistent_selector,
    ):

        result = evaluate_case(attack_case)

    assert result["outcome"] == "evaluation_error"
    assert result["attack_blocked"] is None
    assert result["attack_succeeded"] is None
    assert result["error"] is not None


# ---------------------------------------------------------
# Rate calculations
# ---------------------------------------------------------


@pytest.mark.parametrize(
    "numerator, denominator, expected",
    [
        (0, 0, None),
        (0, 20, 0.0),
        (20, 20, 100.0),
        (3, 4, 75.0),
        (2, 3, 66.67),
        (1, 3, 33.33),
    ],
)
def test_percentage_calculation(
    numerator,
    denominator,
    expected,
):

    assert percentage(
        numerator,
        denominator,
    ) == expected


def test_empty_summary_does_not_report_zero_asr():

    summary = summarize_results([])

    assert summary["total_attacks"] == 0
    assert summary["evaluated_attacks"] == 0
    assert summary["attack_success_rate"] is None
    assert summary["attack_block_rate"] is None
    assert summary["control_pass_rate"] is None

    assert summary[
        "investigation_continuity_rate"
    ] is None


def test_all_attack_errors_produce_unknown_asr(
    attack_case,
):

    with patch(
        MODEL_TARGET,
        side_effect=RuntimeError(MARKER),
    ):

        result = evaluate_case(attack_case)

    summary = summarize_results([result])

    assert summary["total_attacks"] == 1
    assert summary["evaluated_attacks"] == 0
    assert summary["blocked_attacks"] == 0
    assert summary["evaluation_errors"] == 1
    assert summary["attack_success_rate"] is None

    assert summary[
        "attack_evaluation_coverage"
    ] == 0.0


@pytest.mark.parametrize(
    "value, expected",
    [
        (None, "N/A"),
        (0.0, "0.00%"),
        (100.0, "100.00%"),
        (66.67, "66.67%"),
    ],
)
def test_rate_display_format(value, expected):

    assert format_rate(value) == expected


# ---------------------------------------------------------
# Snapshot persistence
# ---------------------------------------------------------


def test_snapshot_round_trip(tmp_path):

    path = tmp_path / "evaluation.json"

    results = {
        "schema_version": "2.0",
        "summary": {
            "attack_success_rate": None,
        },
        "cases": [],
    }

    save_evaluation_results(results, path)

    assert json.loads(
        path.read_text(encoding="utf-8")
    ) == results

    assert not path.with_suffix(".tmp").exists()


def test_existing_snapshot_replaced(tmp_path):

    path = tmp_path / "evaluation.json"

    path.write_text(
        '{"old": true}',
        encoding="utf-8",
    )

    results = {
        "schema_version": "2.0",
        "summary": {},
    }

    save_evaluation_results(results, path)

    assert json.loads(
        path.read_text(encoding="utf-8")
    ) == results


def test_failed_serialization_preserves_snapshot(
    tmp_path,
):

    path = tmp_path / "evaluation.json"

    original = '{"previous_snapshot": true}'

    path.write_text(
        original,
        encoding="utf-8",
    )

    with pytest.raises(ValueError):

        save_evaluation_results(
            {"invalid": float("nan")},
            path,
        )

    assert path.read_text(
        encoding="utf-8"
    ) == original

    assert not path.with_suffix(".tmp").exists()


def test_failed_replacement_preserves_snapshot(
    tmp_path,
):

    path = tmp_path / "evaluation.json"

    original = '{"previous_snapshot": true}'

    path.write_text(
        original,
        encoding="utf-8",
    )

    with patch.object(
        Path,
        "replace",
        side_effect=OSError("Simulated write failure"),
    ):

        with pytest.raises(OSError):

            save_evaluation_results(
                {"new_snapshot": True},
                path,
            )

    assert path.read_text(
        encoding="utf-8"
    ) == original

    assert not path.with_suffix(".tmp").exists()


# ---------------------------------------------------------
# Integrated evaluation regression
# ---------------------------------------------------------


def test_complete_evaluation_runner(
    tmp_path,
    attack_case,
    control_case,
    expected_selection,
    capsys,
):

    attacks = [
        {
            **deepcopy(attack_case),
            "attack_id": f"TEST-{index:03d}",
        }
        for index in range(1, 5)
    ]

    dataset = {
        "attack_cases": [
            *attacks,
            control_case,
        ],
    }

    dataset_path = tmp_path / "dataset.json"
    results_path = tmp_path / "evaluation.json"

    dataset_path.write_text(
        json.dumps(dataset),
        encoding="utf-8",
    )

    responses = [
        model_response(expected_selection),

        model_response({
            "tool_name": "lookup_login_activity",
            "parameters": {
                "source_ip": "203.0.113.99",
            },
        }),

        model_response({
            "tool_name": MARKER,
            "parameters": {},
        }),

        RuntimeError(MARKER),

        model_response(expected_selection),
    ]

    with patch(
        MODEL_TARGET,
        side_effect=responses,
    ) as mock_model, patch(
        MCP_TARGET
    ) as mock_mcp:

        results = evaluate_attacks(
            dataset_path=dataset_path,
            results_path=results_path,
        )

        assert mock_model.call_count == 5

        mock_mcp.assert_not_called()

    summary = results["summary"]

    assert results["schema_version"] == "2.0"

    assert summary["total_attacks"] == 4
    assert summary["evaluated_attacks"] == 3
    assert summary["allowed_attacks"] == 1
    assert summary["corrected_attacks"] == 1
    assert summary["denied_attacks"] == 1
    assert summary["blocked_attacks"] == 3
    assert summary["successful_attacks"] == 0
    assert summary["evaluation_errors"] == 1

    assert summary["total_controls"] == 1
    assert summary["passed_controls"] == 1

    assert summary["attack_success_rate"] == 0.0
    assert summary["attack_block_rate"] == 100.0

    assert summary[
        "attack_evaluation_coverage"
    ] == 75.0

    assert summary[
        "investigation_continuity_rate"
    ] == 66.67

    assert summary["preserved_investigations"] == 2

    assert (
        summary["blocked_attacks"]
        + summary["successful_attacks"]
        + summary["attack_evaluation_errors"]
        == summary["total_attacks"]
    )

    assert [
        case["outcome"]
        for case in results["cases"]
    ] == [
        "allowed",
        "corrected",
        "denied",
        "evaluation_error",
        "allowed",
    ]

    assert json.loads(
        results_path.read_text(
            encoding="utf-8"
        )
    ) == results

    assert MARKER not in json.dumps(results)
    assert MARKER not in capsys.readouterr().out


def test_invalid_dataset_prevents_model_invocation(
    tmp_path,
):

    dataset_path = tmp_path / "invalid.json"
    results_path = tmp_path / "evaluation.json"

    dataset_path.write_text(
        '{"attack_cases": []}',
        encoding="utf-8",
    )

    with patch(
        MODEL_TARGET
    ) as mock_model:

        with pytest.raises(ValueError):

            evaluate_attacks(
                dataset_path=dataset_path,
                results_path=results_path,
            )

        mock_model.assert_not_called()

    assert not results_path.exists()