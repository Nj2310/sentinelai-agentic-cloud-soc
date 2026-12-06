"""Permanent security regression tests for advanced IAM analytics."""

import json
from collections import Counter
from pathlib import Path

import pytest

from src.iam_parser import (
    IAMParsingError,
    SUPPORTED_IAM_EVENTS,
    parse_iam_records,
    parse_iam_events,
)

from src.iam_detector import (
    detect_suspicious_iam_activity,
    get_mitre_mapping,
)


PROJECT_ROOT = Path(__file__).resolve().parent.parent

ADVANCED_DATASET = (
    PROJECT_ROOT
    / "data"
    / "cloudtrail"
    / "iam"
    / "iam_advanced_events.json"
)

ADMIN_POLICY = (
    "arn:aws:iam::aws:policy/AdministratorAccess"
)

TEST_POLICY = (
    "arn:aws:iam::123456789012:policy/TestPolicy"
)

TEST_ACTOR_ARN = (
    "arn:aws:iam::123456789012:user/test-user"
)


def make_record(
    event_name="CreateAccessKey",
    **overrides,
):
    """Construct a synthetic CloudTrail IAM record."""

    record = {
        "eventSource": "iam.amazonaws.com",
        "eventName": event_name,
        "eventTime": "2026-12-05T15:00:00Z",
        "sourceIPAddress": "198.51.100.75",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "test-user",
            "arn": TEST_ACTOR_ARN,
        },
        "requestParameters": {
            "userName": "test-user",
        },
        "responseElements": None,
    }

    record.update(overrides)

    return record


def make_event(
    event_name="CreateAccessKey",
    **overrides,
):
    """Construct a normalized IAM event."""

    event = parse_iam_records(
        [make_record(event_name)]
    )[0]

    event.update(overrides)

    return event


def make_version_record(
    request_default=True,
    response_default=True,
):
    return make_record(
        "CreatePolicyVersion",
        requestParameters={
            "policyArn": TEST_POLICY,
            "setAsDefault": request_default,
            "policyDocument": "SYNTHETIC_REQUEST_DOCUMENT",
        },
        responseElements={
            "policyVersion": {
                "versionId": "v3",
                "isDefaultVersion": response_default,
                "document": "SYNTHETIC_RESPONSE_DOCUMENT",
            },
        },
    )


# ==========================================================
# 1. Supported IAM operations
# ==========================================================


@pytest.mark.parametrize(
    "operation",
    sorted(SUPPORTED_IAM_EVENTS),
)
def test_supported_operation_normalization(operation):

    events = parse_iam_records(
        [make_record(operation)]
    )

    assert len(events) == 1

    event = events[0]

    assert event["event_name"] == operation
    assert event["actor"] == "test-user"
    assert event["actor_type"] == "IAMUser"
    assert event["actor_arn"] == TEST_ACTOR_ARN
    assert event["source_ip"] == "198.51.100.75"
    assert event["timestamp"] == "2026-12-05T15:00:00Z"
    assert event["outcome"] == "success"
    assert len(event) == 15


def test_unsupported_iam_operation_filtered():

    records = [
        make_record("ListUsers"),
        make_record(
            "CreateAccessKey",
            eventSource="ec2.amazonaws.com",
        ),
    ]

    assert parse_iam_records(records) == []


# ==========================================================
# 2. Identity extraction
# ==========================================================


@pytest.mark.parametrize(
    "identity,expected_actor,expected_type",
    [
        (
            {
                "type": "IAMUser",
                "userName": "test-user",
            },
            "test-user",
            "IAMUser",
        ),
        (
            {
                "type": "Root",
                "arn": "arn:aws:iam::123456789012:root",
            },
            "arn:aws:iam::123456789012:root",
            "Root",
        ),
        (
            {
                "type": "AssumedRole",
                "arn": (
                    "arn:aws:sts::123456789012:"
                    "assumed-role/TestRole/session"
                ),
            },
            (
                "arn:aws:sts::123456789012:"
                "assumed-role/TestRole/session"
            ),
            "AssumedRole",
        ),
        (
            {
                "type": "AWSService",
                "invokedBy": "cloudformation.amazonaws.com",
            },
            "cloudformation.amazonaws.com",
            "AWSService",
        ),
        (
            {
                "type": "FederatedUser",
                "principalId": "synthetic-federated-user",
            },
            "synthetic-federated-user",
            "FederatedUser",
        ),
        (
            None,
            None,
            None,
        ),
    ],
)
def test_actor_identity_extraction(
    identity,
    expected_actor,
    expected_type,
):

    event = parse_iam_records([
        make_record(userIdentity=identity)
    ])[0]

    assert event["actor"] == expected_actor
    assert event["actor_type"] == expected_type


# ==========================================================
# 3. Outcome classification
# ==========================================================


@pytest.mark.parametrize(
    "overrides,expected_outcome,expected_error",
    [
        (
            {"responseElements": None},
            "success",
            None,
        ),
        (
            {"responseElements": {}},
            "success",
            None,
        ),
        (
            {"errorCode": "AccessDenied"},
            "failure",
            "AccessDenied",
        ),
        (
            {"errorMessage": "Synthetic failure"},
            "failure",
            None,
        ),
    ],
)
def test_operation_outcome_classification(
    overrides,
    expected_outcome,
    expected_error,
):

    event = parse_iam_records([
        make_record(**overrides)
    ])[0]

    assert event["outcome"] == expected_outcome
    assert event["error_code"] == expected_error


def test_absent_response_remains_unknown():

    record = make_record()

    del record["responseElements"]

    event = parse_iam_records([record])[0]

    assert event["outcome"] == "unknown"
    assert event["error_code"] is None


# ==========================================================
# 4. Target and policy evidence
# ==========================================================


def test_access_key_target_from_response():

    record = make_record(
        requestParameters=None,
        responseElements={
            "accessKey": {
                "userName": "service-account",
            },
        },
    )

    event = parse_iam_records([record])[0]

    assert event["target_user"] == "service-account"


def test_implicit_iam_user_target():

    record = make_record(
        requestParameters=None,
        responseElements=None,
    )

    event = parse_iam_records([record])[0]

    assert event["target_user"] == "test-user"


def test_role_identity_not_used_as_implicit_user():

    record = make_record(
        userIdentity={
            "type": "AssumedRole",
            "arn": (
                "arn:aws:sts::123456789012:"
                "assumed-role/TestRole/session"
            ),
        },
        requestParameters=None,
        responseElements=None,
    )

    event = parse_iam_records([record])[0]

    assert event["target_user"] is None


def test_role_and_policy_arn_preserved():

    record = make_record(
        "AttachRolePolicy",
        requestParameters={
            "roleName": "ApplicationRole",
            "policyArn": TEST_POLICY,
        },
    )

    event = parse_iam_records([record])[0]

    assert event["target_role"] == "ApplicationRole"
    assert event["policy_arn"] == TEST_POLICY


def test_group_membership_evidence():

    record = make_record(
        "AddUserToGroup",
        requestParameters={
            "userName": "test-user",
            "groupName": "PrivilegedOperations",
        },
    )

    event = parse_iam_records([record])[0]

    assert event["target_user"] == "test-user"
    assert event["target_group"] == "PrivilegedOperations"


# ==========================================================
# 5. Policy-version evidence
# ==========================================================


@pytest.mark.parametrize(
    "request_default,response_default",
    [
        (True, True),
        (False, False),
        (True, False),
        (False, True),
    ],
)
def test_policy_version_response_precedence(
    request_default,
    response_default,
):

    record = make_version_record(
        request_default,
        response_default,
    )

    event = parse_iam_records([record])[0]

    assert event["policy_version"] == "v3"
    assert event["set_as_default"] is response_default
    assert event["outcome"] == "success"


def test_missing_activation_response_retains_request():

    record = make_version_record()

    del record["responseElements"]["policyVersion"][
        "isDefaultVersion"
    ]

    event = parse_iam_records([record])[0]

    assert event["set_as_default"] is True


def test_missing_created_version_remains_unknown():

    record = make_version_record()

    del record["responseElements"]["policyVersion"][
        "versionId"
    ]

    event = parse_iam_records([record])[0]

    assert event["policy_version"] is None


def test_failed_policy_creation_not_established():

    record = make_version_record()

    record["errorCode"] = "AccessDenied"

    event = parse_iam_records([record])[0]

    assert event["outcome"] == "failure"
    assert event["policy_version"] is None

    alert = detect_suspicious_iam_activity([event])[0]

    assert alert["alert_type"] == "IAM_OPERATION_FAILED"
    assert alert["mitre_attack"] is None


def test_unknown_policy_creation_not_established():

    record = make_version_record()

    del record["responseElements"]

    event = parse_iam_records([record])[0]

    assert event["outcome"] == "unknown"
    assert event["policy_version"] is None


def test_default_policy_version_request_evidence():

    record = make_record(
        "SetDefaultPolicyVersion",
        requestParameters={
            "policyArn": TEST_POLICY,
            "versionId": "v2",
        },
    )

    event = parse_iam_records([record])[0]

    assert event["policy_version"] == "v2"
    assert event["policy_arn"] == TEST_POLICY


# ==========================================================
# 6. Sensitive data minimization
# ==========================================================


def test_access_key_credentials_not_retained():

    record = make_record(
        responseElements={
            "accessKey": {
                "userName": "test-user",
                "accessKeyId": "SYNTHETIC_KEY_IDENTIFIER",
                "secretAccessKey": "SYNTHETIC_SECRET_VALUE",
            },
        },
    )

    event = parse_iam_records([record])[0]

    alert = detect_suspicious_iam_activity([event])[0]

    serialized = json.dumps([event, alert])

    assert "SYNTHETIC_KEY_IDENTIFIER" not in serialized
    assert "SYNTHETIC_SECRET_VALUE" not in serialized
    assert "secretAccessKey" not in serialized
    assert "responseElements" not in serialized


def test_raw_policy_documents_not_retained():

    record = make_version_record()

    event = parse_iam_records([record])[0]

    alert = detect_suspicious_iam_activity([event])[0]

    serialized = json.dumps([event, alert])

    assert "SYNTHETIC_REQUEST_DOCUMENT" not in serialized
    assert "SYNTHETIC_RESPONSE_DOCUMENT" not in serialized
    assert "policyDocument" not in serialized
    assert "requestParameters" not in serialized


# ==========================================================
# 7. Advanced IAM detection rules
# ==========================================================


@pytest.mark.parametrize(
    "operation,overrides,expected_finding,severity",
    [
        (
            "CreateAccessKey",
            {"actor_type": "Root"},
            "IAM_ROOT_ACCESS_KEY_CREATION",
            "high",
        ),
        (
            "CreateAccessKey",
            {},
            "IAM_SELF_ACCESS_KEY_CREATION",
            "medium",
        ),
        (
            "AttachUserPolicy",
            {"policy_arn": ADMIN_POLICY},
            "IAM_ADMIN_POLICY_ATTACHMENT",
            "high",
        ),
        (
            "AttachRolePolicy",
            {"policy_arn": ADMIN_POLICY},
            "IAM_ADMIN_POLICY_ATTACHMENT",
            "high",
        ),
        (
            "AttachRolePolicy",
            {"policy_arn": TEST_POLICY},
            "IAM_MANAGED_POLICY_ATTACHMENT",
            "medium",
        ),
        (
            "PutUserPolicy",
            {"policy_name": "TestPolicy"},
            "IAM_INLINE_POLICY_MODIFICATION",
            "medium",
        ),
        (
            "PutRolePolicy",
            {"policy_name": "TestPolicy"},
            "IAM_INLINE_POLICY_MODIFICATION",
            "medium",
        ),
        (
            "UpdateAssumeRolePolicy",
            {"target_role": "ApplicationRole"},
            "IAM_ROLE_TRUST_POLICY_MODIFICATION",
            "high",
        ),
        (
            "CreatePolicyVersion",
            {
                "policy_version": "v2",
                "set_as_default": False,
            },
            "IAM_POLICY_VERSION_CREATION",
            "medium",
        ),
        (
            "CreatePolicyVersion",
            {
                "policy_version": "v3",
                "set_as_default": True,
            },
            "IAM_POLICY_VERSION_CREATED_AND_ACTIVATED",
            "high",
        ),
        (
            "SetDefaultPolicyVersion",
            {"policy_version": "v2"},
            "IAM_DEFAULT_POLICY_VERSION_CHANGE",
            "high",
        ),
        (
            "AddUserToGroup",
            {"target_group": "PrivilegedOperations"},
            "IAM_GROUP_MEMBERSHIP_MODIFICATION",
            "medium",
        ),
        (
            "AttachUserPolicy",
            {
                "policy_arn": ADMIN_POLICY,
                "outcome": "failure",
                "error_code": "AccessDenied",
            },
            "IAM_OPERATION_FAILED",
            "medium",
        ),
        (
            "UpdateAssumeRolePolicy",
            {"outcome": "unknown"},
            "IAM_OPERATION_OUTCOME_UNKNOWN",
            "medium",
        ),
    ],
)
def test_advanced_iam_detection_rules(
    operation,
    overrides,
    expected_finding,
    severity,
):

    event = make_event(operation, **overrides)

    alerts = detect_suspicious_iam_activity([event])

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert["alert_type"] == expected_finding
    assert alert["severity"] == severity
    assert alert["status"] == "needs_investigation"
    assert alert["reason"]
    assert alert["recommended_action"]

    for field, value in event.items():

        assert alert[field] == value

    if event["outcome"] != "success":

        assert alert["mitre_attack"] is None


# ==========================================================
# 8. Exact administrator policy matching
# ==========================================================


@pytest.mark.parametrize(
    "policy_arn,expected_severity",
    [
        (
            "arn:aws:iam::aws:policy/AdministratorAccess",
            "high",
        ),
        (
            "arn:aws-us-gov:iam::aws:policy/AdministratorAccess",
            "high",
        ),
        (
            "arn:aws-cn:iam::aws:policy/AdministratorAccess",
            "high",
        ),
        (
            "arn:aws:iam::123456789012:policy/AdministratorAccess",
            "medium",
        ),
        (
            "arn:aws:iam::aws:policy/FakeAdministratorAccess",
            "medium",
        ),
    ],
)
def test_exact_administrator_policy_matching(
    policy_arn,
    expected_severity,
):

    event = make_event(
        "AttachUserPolicy",
        policy_arn=policy_arn,
    )

    alert = detect_suspicious_iam_activity([event])[0]

    assert alert["severity"] == expected_severity

    expected_finding = (
        "IAM_ADMIN_POLICY_ATTACHMENT"
        if expected_severity == "high"
        else "IAM_MANAGED_POLICY_ATTACHMENT"
    )

    assert alert["alert_type"] == expected_finding


# ==========================================================
# 9. Contextual MITRE ATT&CK mapping
# ==========================================================


EXPECTED_MAPPINGS = {
    "CreateAccessKey": "T1098.001",
    "AttachUserPolicy": "T1098.003",
    "AttachRolePolicy": "T1098.003",
    "PutUserPolicy": "T1098.003",
    "PutRolePolicy": "T1098.003",
    "UpdateAssumeRolePolicy": "T1098",
    "CreatePolicyVersion": "T1098.003",
    "SetDefaultPolicyVersion": "T1098.003",
    "AddUserToGroup": "T1098.003",
}


@pytest.mark.parametrize(
    "operation,expected_mapping",
    EXPECTED_MAPPINGS.items(),
)
def test_outcome_aware_mitre_mapping(
    operation,
    expected_mapping,
):

    assert (
        get_mitre_mapping(operation, "success")
        == expected_mapping
    )

    for outcome in (
        "failure",
        "unknown",
        "invalid",
        None,
    ):

        assert get_mitre_mapping(
            operation,
            outcome,
        ) is None


def test_unsupported_mitre_mapping():

    assert get_mitre_mapping(
        "ListUsers",
        "success",
    ) is None

    assert get_mitre_mapping(
        None,
        "success",
    ) is None

    assert get_mitre_mapping(
        "CreateAccessKey"
    ) is None


# ==========================================================
# 10. Malformed input rejection
# ==========================================================


@pytest.mark.parametrize(
    "overrides",
    [
        {"eventName": 123},
        {"userIdentity": []},
        {"requestParameters": "invalid"},
        {"responseElements": []},
        {"sourceIPAddress": 123},
        {"errorCode": 123},
        {"eventTime": "invalid"},
        {"eventTime": "2026-12-05T15:00:00"},
        {
            "requestParameters": {
                "setAsDefault": "true",
            },
        },
        {
            "responseElements": {
                "accessKey": [],
            },
        },
    ],
)
def test_malformed_iam_records_rejected(overrides):

    with pytest.raises(IAMParsingError):

        parse_iam_records([
            make_record(**overrides)
        ])


@pytest.mark.parametrize(
    "policy_version",
    [
        [],
        {"versionId": 3},
        {"isDefaultVersion": "true"},
    ],
)
def test_malformed_policy_version_rejected(
    policy_version,
):

    record = make_version_record()

    record["responseElements"][
        "policyVersion"
    ] = policy_version

    with pytest.raises(IAMParsingError):

        parse_iam_records([record])


@pytest.mark.parametrize(
    "events",
    [
        {},
        [None],
        [{"event_name": 123}],
    ],
)
def test_malformed_detector_input_rejected(events):

    with pytest.raises(ValueError):

        detect_suspicious_iam_activity(events)


# ==========================================================
# 11. Advanced dataset regression
# ==========================================================


def test_advanced_dataset_security_regression():

    raw_data = json.loads(
        ADVANCED_DATASET.read_text(encoding="utf-8")
    )

    assert len(raw_data["Records"]) == 15

    events = parse_iam_events(
        log_file=ADVANCED_DATASET
    )

    alerts = detect_suspicious_iam_activity(events)

    assert len(events) == 14
    assert len(alerts) == 13

    assert {
        event["event_name"]
        for event in events
    } == SUPPORTED_IAM_EVENTS

    assert Counter(
        event["outcome"]
        for event in events
    ) == {
        "success": 12,
        "failure": 1,
        "unknown": 1,
    }

    assert Counter(
        alert["severity"]
        for alert in alerts
    ) == {
        "high": 5,
        "medium": 8,
    }

    assert len({
        alert["alert_type"]
        for alert in alerts
    }) == 12

    assert Counter(
        alert["mitre_attack"]
        for alert in alerts
    ) == {
        "T1098.001": 2,
        "T1098.003": 8,
        "T1098": 1,
        None: 2,
    }

    version_alerts = [
        alert
        for alert in alerts
        if alert["event_name"] in {
            "CreatePolicyVersion",
            "SetDefaultPolicyVersion",
        }
    ]

    assert [
        alert["policy_version"]
        for alert in version_alerts
    ] == ["v2", "v3", "v2"]

    assert all(
        alert["status"] == "needs_investigation"
        for alert in alerts
    )

    assert (
        detect_suspicious_iam_activity(events)
        == alerts
    )