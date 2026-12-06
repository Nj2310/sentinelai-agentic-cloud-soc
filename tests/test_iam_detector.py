"""Regression tests for IAM access key detection."""

import pytest

from src.iam_parser import parse_iam_events

from src.iam_detector import (
    detect_suspicious_iam_activity,
)


def make_access_key_event(**overrides):
    event = {
        "timestamp": "2026-11-09T14:00:00Z",
        "event_name": "CreateAccessKey",
        "source_ip": "192.0.2.10",
        "actor": "security-admin",
        "actor_type": "IAMUser",
        "actor_arn": (
            "arn:aws:iam::123456789012:user/security-admin"
        ),
        "target_user": "service-account",
        "target_role": None,
        "target_group": None,
        "policy_arn": None,
        "policy_name": None,
        "policy_version": None,
        "set_as_default": None,
        "outcome": "success",
        "error_code": None,
    }

    event.update(overrides)

    return event


def test_iam_self_access_key_creation():
    events = parse_iam_events()

    alerts = detect_suspicious_iam_activity(events)

    assert len(alerts) == 1

    alert = alerts[0]

    assert (
        alert["alert_type"]
        == "IAM_SELF_ACCESS_KEY_CREATION"
    )

    assert alert["actor"] == "compromised-user"
    assert alert["target_user"] == "compromised-user"
    assert alert["actor_type"] == "IAMUser"
    assert alert["severity"] == "medium"
    assert alert["outcome"] == "success"
    assert alert["mitre_attack"] == "T1098.001"
    assert alert["status"] == "needs_investigation"


def test_iam_admin_creating_key_for_another_user():
    events = [
        make_access_key_event()
    ]

    alerts = detect_suspicious_iam_activity(events)

    assert alerts == []


@pytest.mark.parametrize(
    "outcome,expected_finding",
    [
        (
            "failure",
            "IAM_OPERATION_FAILED",
        ),
        (
            "unknown",
            "IAM_OPERATION_OUTCOME_UNKNOWN",
        ),
    ],
)
def test_cross_user_key_creation_non_success(
    outcome,
    expected_finding,
):
    event = make_access_key_event(
        outcome=outcome,
        error_code=(
            "AccessDenied"
            if outcome == "failure"
            else None
        ),
    )

    alerts = detect_suspicious_iam_activity([event])

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert["alert_type"] == expected_finding
    assert alert["severity"] == "medium"
    assert alert["outcome"] == outcome
    assert alert["mitre_attack"] is None
    assert alert["error_code"] == event["error_code"]
    assert alert["status"] == "needs_investigation"


def test_missing_outcome_is_not_assumed_successful():
    event = make_access_key_event()

    del event["outcome"]

    alerts = detect_suspicious_iam_activity([event])

    assert len(alerts) == 1

    assert (
        alerts[0]["alert_type"]
        == "IAM_OPERATION_OUTCOME_UNKNOWN"
    )

    assert alerts[0]["outcome"] == "unknown"
    assert alerts[0]["mitre_attack"] is None


def test_assumed_role_not_classified_as_iam_self_key_creation():
    event = make_access_key_event(
        actor="service-account",
        actor_type="AssumedRole",
        actor_arn=(
            "arn:aws:sts::123456789012:"
            "assumed-role/TestRole/test-session"
        ),
        target_user="service-account",
    )

    alerts = detect_suspicious_iam_activity([event])

    assert alerts == []