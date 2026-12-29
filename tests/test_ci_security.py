from pathlib import Path

import pytest

from src.ci_security_policy import (
    CISecurityError,
    parse_workflow,
    validate_workflow,
)


WORKFLOW = (
    Path(__file__).resolve().parents[1]
    / ".github"
    / "workflows"
    / "security-ci.yml"
)


@pytest.fixture
def workflow():
    return parse_workflow(
        WORKFLOW.read_text(encoding="utf-8")
    )


def test_actual_workflow_passes(workflow):
    validate_workflow(workflow)


@pytest.mark.parametrize(
    "permissions",
    [
        {"contents": "write"},
        {"contents": "read", "id-token": "write"},
        "write-all",
        {},
    ],
)
def test_excessive_permissions_denied(workflow, permissions):
    workflow["permissions"] = permissions

    with pytest.raises(CISecurityError):
        validate_workflow(workflow)


def test_privileged_pr_trigger_denied(workflow):
    workflow["on"]["pull_request_target"] = {}

    with pytest.raises(CISecurityError):
        validate_workflow(workflow)


@pytest.mark.parametrize(
    "job_id",
    [
        "regression-tests",
        "dependency-audit",
        "secret-scan",
    ],
)
def test_missing_security_job_denied(workflow, job_id):
    del workflow["jobs"][job_id]

    with pytest.raises(CISecurityError):
        validate_workflow(workflow)


@pytest.mark.parametrize(
    "action",
    [
        "actions/checkout@main",
        "actions/checkout@v7",
        "unknown/action@main",
    ],
)
def test_unapproved_actions_denied(workflow, action):
    workflow["jobs"]["regression-tests"]["steps"][0]["uses"] = action

    with pytest.raises(CISecurityError):
        validate_workflow(workflow)


def test_persisted_credentials_denied(workflow):
    workflow["jobs"]["regression-tests"]["steps"][0]["with"][
        "persist-credentials"
    ] = True

    with pytest.raises(CISecurityError):
        validate_workflow(workflow)


@pytest.mark.parametrize(
    "key,value",
    [
        ("SENTINELAI_LLM_PROVIDER", "claude"),
        ("SENTINELAI_DATA_SOURCE", "aws"),
        ("SENTINELAI_EXECUTION_MODE", "tenant"),
        ("SENTINELAI_BEDROCK_ENABLED", "true"),
        ("AWS_SECRET_ACCESS_KEY", "synthetic-test-value"),
    ],
)
def test_unsafe_environment_denied(workflow, key, value):
    workflow["jobs"]["regression-tests"]["env"][key] = value

    with pytest.raises(CISecurityError):
        validate_workflow(workflow)


def test_disabled_regression_denied(workflow):
    workflow["jobs"]["regression-tests"]["steps"][-1][
        "run"
    ] = "echo tests skipped"

    with pytest.raises(CISecurityError):
        validate_workflow(workflow)


def test_continue_on_error_denied(workflow):
    workflow["jobs"]["dependency-audit"][
        "continue-on-error"
    ] = True

    with pytest.raises(CISecurityError):
        validate_workflow(workflow)


def test_vulnerability_suppression_denied(workflow):
    workflow["jobs"]["dependency-audit"]["steps"][-1][
        "run"
    ] += " --ignore-vuln TEST-CVE"

    with pytest.raises(CISecurityError):
        validate_workflow(workflow)


def test_secret_scan_suppression_denied(workflow):
    workflow["jobs"]["secret-scan"]["steps"][-1]["run"] = (
        workflow["jobs"]["secret-scan"]["steps"][-1]["run"]
        .replace("--exit-code 1", "--exit-code 0")
    )

    with pytest.raises(CISecurityError):
        validate_workflow(workflow)


def test_modified_scanner_checksum_denied(workflow):
    workflow["jobs"]["secret-scan"]["steps"][-1]["env"][
        "GITLEAKS_SHA256"
    ] = "0" * 64

    with pytest.raises(CISecurityError):
        validate_workflow(workflow)


def test_shallow_secret_scan_checkout_denied(workflow):
    workflow["jobs"]["secret-scan"]["steps"][0]["with"][
        "fetch-depth"
    ] = 1

    with pytest.raises(CISecurityError):
        validate_workflow(workflow)


def test_untrusted_runner_denied(workflow):
    workflow["jobs"]["secret-scan"]["runs-on"] = "self-hosted"

    with pytest.raises(CISecurityError):
        validate_workflow(workflow)


@pytest.mark.parametrize(
    "text",
    [
        "permissions: read\npermissions: write\n",
        "a: &anchor value\nb: *anchor\n",
        "- invalid\n- workflow\n",
        "jobs: [",
    ],
)
def test_unsafe_yaml_rejected(text):
    with pytest.raises(CISecurityError):
        parse_workflow(text)


@pytest.mark.parametrize("comment_out", [False, True])
def test_history_count_guard_required(workflow, comment_out):
    step = workflow["jobs"]["secret-scan"]["steps"][-1]

    guard = """grep -Eq '[1-9][0-9]* commits? scanned' "$tool_dir/history.log" """

    guard = guard.rstrip()

    assert guard in step["run"]

    step["run"] = step["run"].replace(
        guard,
        "# " + guard if comment_out else "",
        1,
    )

    with pytest.raises(CISecurityError):
        validate_workflow(workflow)
