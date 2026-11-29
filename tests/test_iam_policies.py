import json
from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).resolve().parent.parent
IAM_POLICY_DIR = PROJECT_ROOT / "infrastructure" / "iam"

IDENTITY_POLICY_PATH = (
    IAM_POLICY_DIR / "cloudtrail_read_only_policy.json"
)

BOUNDARY_POLICY_PATH = (
    IAM_POLICY_DIR / "investigation_permissions_boundary.json"
)

APPROVED_ACTION = "cloudtrail:LookupEvents"

REQUIRED_DENIED_ACTIONS = {
    "cloudtrail:StopLogging",
    "cloudtrail:DeleteTrail",
    "cloudtrail:UpdateTrail",
    "iam:CreateAccessKey",
    "iam:AttachRolePolicy",
    "iam:PutRolePolicy",
    "iam:PassRole",
    "iam:UpdateAssumeRolePolicy",
}


def load_policy(path):
    """Load an IAM policy from a local JSON file."""
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


@pytest.fixture
def identity_policy():
    return load_policy(IDENTITY_POLICY_PATH)


@pytest.fixture
def boundary_policy():
    return load_policy(BOUNDARY_POLICY_PATH)


@pytest.mark.parametrize(
    "policy_path",
    [IDENTITY_POLICY_PATH, BOUNDARY_POLICY_PATH],
)
def test_policy_file_exists(policy_path):
    assert policy_path.is_file()


@pytest.mark.parametrize(
    "policy_path",
    [IDENTITY_POLICY_PATH, BOUNDARY_POLICY_PATH],
)
def test_policy_version(policy_path):
    policy = load_policy(policy_path)

    assert policy["Version"] == "2012-10-17"


@pytest.mark.parametrize(
    "policy_path",
    [IDENTITY_POLICY_PATH, BOUNDARY_POLICY_PATH],
)
def test_policy_statements_are_valid(policy_path):
    policy = load_policy(policy_path)

    assert isinstance(policy["Statement"], list)
    assert policy["Statement"]

    for statement in policy["Statement"]:
        assert statement["Effect"] in {"Allow", "Deny"}
        assert statement["Resource"] == "*"

        assert (
            ("Action" in statement)
            != ("NotAction" in statement)
        )

        action_key = (
            "Action" if "Action" in statement else "NotAction"
        )

        actions = statement[action_key]

        assert isinstance(actions, list)
        assert actions
        assert all(
            isinstance(action, str) and action.strip()
            for action in actions
        )


@pytest.mark.parametrize(
    "policy_path",
    [IDENTITY_POLICY_PATH, BOUNDARY_POLICY_PATH],
)
def test_only_approved_action_is_allowed(policy_path):
    policy = load_policy(policy_path)

    allowed_actions = set()

    for statement in policy["Statement"]:
        if statement["Effect"] == "Allow":
            assert "NotAction" not in statement

            allowed_actions.update(statement["Action"])

    assert allowed_actions == {APPROVED_ACTION}


@pytest.mark.parametrize(
    "policy_path",
    [IDENTITY_POLICY_PATH, BOUNDARY_POLICY_PATH],
)
def test_no_wildcard_allow_actions(policy_path):
    policy = load_policy(policy_path)

    for statement in policy["Statement"]:
        if statement["Effect"] == "Allow":
            assert "NotAction" not in statement

            for action in statement["Action"]:
                assert "*" not in action
                assert "?" not in action


@pytest.mark.parametrize(
    "action",
    sorted(REQUIRED_DENIED_ACTIONS),
)
def test_sensitive_actions_are_explicitly_denied(
    identity_policy,
    action,
):
    denied_actions = set()

    for statement in identity_policy["Statement"]:
        if statement["Effect"] == "Deny":
            assert "Condition" not in statement

            denied_actions.update(
                statement.get("Action", [])
            )

    assert action in denied_actions


def test_identity_policy_has_expected_statements(
    identity_policy,
):
    assert len(identity_policy["Statement"]) == 3

    expected_sids = {
        "AllowCloudTrailEventLookup",
        "DenyCloudTrailModification",
        "DenySelectedPrivilegeEscalationActions",
    }

    actual_sids = {
        statement["Sid"]
        for statement in identity_policy["Statement"]
    }

    assert actual_sids == expected_sids


def test_identity_policy_does_not_deny_approved_action(
    identity_policy,
):
    for statement in identity_policy["Statement"]:
        if statement["Effect"] == "Deny":
            assert "NotAction" not in statement
            assert APPROVED_ACTION not in statement["Action"]

            for action in statement["Action"]:
                assert "*" not in action
                assert "?" not in action


def test_boundary_has_expected_statements(boundary_policy):
    assert len(boundary_policy["Statement"]) == 2

    expected_sids = {
        "AllowOnlyCloudTrailEventLookup",
        "DenyAllOtherActions",
    }

    actual_sids = {
        statement["Sid"]
        for statement in boundary_policy["Statement"]
    }

    assert actual_sids == expected_sids


def test_boundary_explicitly_denies_all_other_actions(
    boundary_policy,
):
    deny_statements = [
        statement
        for statement in boundary_policy["Statement"]
        if statement["Effect"] == "Deny"
    ]

    assert len(deny_statements) == 1

    deny_statement = deny_statements[0]

    assert deny_statement["NotAction"] == [APPROVED_ACTION]
    assert deny_statement["Resource"] == "*"
    assert "Action" not in deny_statement
    assert "Condition" not in deny_statement


@pytest.mark.parametrize(
    "policy_path",
    [IDENTITY_POLICY_PATH, BOUNDARY_POLICY_PATH],
)
def test_no_unexpected_policy_fields(policy_path):
    policy = load_policy(policy_path)

    assert set(policy) == {"Version", "Statement"}

    for statement in policy["Statement"]:
        expected_fields = {
            "Sid",
            "Effect",
            "Resource",
        }

        if "Action" in statement:
            expected_fields.add("Action")
        else:
            expected_fields.add("NotAction")

        assert set(statement) == expected_fields