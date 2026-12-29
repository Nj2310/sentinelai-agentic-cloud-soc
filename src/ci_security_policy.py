"""Repository-specific CI security configuration validation."""

import yaml


CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
SETUP_PYTHON = "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"

GITLEAKS_SHA256 = (
    "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
)

EXPECTED_JOBS = {
    "regression-tests",
    "dependency-audit",
    "secret-scan",
}

EXPECTED_ENV = {
    "SENTINELAI_LLM_PROVIDER": "ollama",
    "SENTINELAI_EXECUTION_MODE": "legacy",
    "SENTINELAI_DATA_SOURCE": "synthetic",
    "SENTINELAI_SYNTHETIC_DATASET": "baseline",
    "SENTINELAI_BEDROCK_ENABLED": "false",
    "AWS_EC2_METADATA_DISABLED": "true",
    "PYTHONUTF8": "1",
}


class CISecurityError(ValueError):
    pass


class UniqueKeyLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        result = {}

        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)

            if not isinstance(key, str):
                raise CISecurityError("invalid_yaml_key")

            if key in result:
                raise CISecurityError("duplicate_yaml_key")

            result[key] = self.construct_object(
                value_node, deep=deep
            )

        return result


def parse_workflow(text):
    try:
        for event in yaml.parse(text):
            if getattr(event, "anchor", None) is not None:
                raise CISecurityError("yaml_anchors_not_allowed")

        result = yaml.load(text, Loader=UniqueKeyLoader)

    except yaml.YAMLError:
        raise CISecurityError("invalid_yaml") from None

    if not isinstance(result, dict):
        raise CISecurityError("invalid_workflow")

    return result


def require(condition, reason):
    if not condition:
        raise CISecurityError(reason)


def validate_workflow(workflow):
    require(
        isinstance(workflow, dict),
        "invalid_workflow",
    )

    require(
        set(workflow) == {
            "name", "on", "permissions", "concurrency", "jobs"
        },
        "invalid_workflow_fields",
    )

    require(
        workflow["permissions"] == {"contents": "read"},
        "invalid_token_permissions",
    )

    require(
        workflow["on"] == {
            "push": {"branches": ["main"]},
            "pull_request": {"branches": ["main"]},
            "workflow_dispatch": None,
        },
        "invalid_workflow_triggers",
    )

    require(
        workflow["concurrency"] == {
            "group": "${{ github.workflow }}-${{ github.ref }}",
            "cancel-in-progress": True,
        },
        "invalid_concurrency",
    )

    jobs = workflow["jobs"]

    require(
        isinstance(jobs, dict) and set(jobs) == EXPECTED_JOBS,
        "required_jobs_missing_or_unapproved",
    )

    for job_id, job in jobs.items():
        validate_job(job_id, job)


def validate_job(job_id, job):
    require(isinstance(job, dict), "invalid_job")

    fields = {"name", "runs-on", "timeout-minutes", "steps"}

    if job_id == "regression-tests":
        fields.update({"strategy", "env"})

    require(set(job) == fields, "invalid_job_fields")

    timeout = job["timeout-minutes"]

    require(
        type(timeout) is int and 1 <= timeout <= 15,
        "invalid_job_timeout",
    )

    if job_id == "regression-tests":
        require(
            job["runs-on"] == "${{ matrix.os }}",
            "invalid_regression_runner",
        )

        require(
            job["strategy"] == {
                "fail-fast": False,
                "matrix": {
                    "os": ["ubuntu-latest", "windows-latest"]
                },
            },
            "invalid_test_matrix",
        )

        require(
            job["env"] == EXPECTED_ENV,
            "invalid_execution_scope",
        )

    else:
        require(
            job["runs-on"] == "ubuntu-latest",
            "invalid_security_runner",
        )

    steps = job["steps"]

    require(
        isinstance(steps, list) and bool(steps),
        "invalid_steps",
    )

    for step in steps:
        validate_step(job_id, step)

    actions = [
        step["uses"]
        for step in steps
        if "uses" in step
    ]

    expected = [CHECKOUT]

    if job_id != "secret-scan":
        expected.append(SETUP_PYTHON)

    require(actions == expected, "invalid_action_sequence")

    commands = [
        step["run"]
        for step in steps
        if "run" in step
    ]

    if job_id == "regression-tests":
        require(
            commands == [
                "python --version",
                "python -m pip install --disable-pip-version-check --no-input -r requirements.txt",
                "python -m pip check",
                "python -m compileall -q src dashboard tests",
                "python -m pytest -q",
            ],
            "regression_commands_changed",
        )

    elif job_id == "dependency-audit":
        require(len(commands) == 2, "invalid_audit_steps")

        require(
            "python -m venv" in commands[0]
            and "-r requirements.txt" in commands[0]
            and "-r requirements-ci.txt" in commands[0],
            "invalid_audit_installation",
        )

        require(
            'PIPAPI_PYTHON_LOCATION="$RUNNER_TEMP/sentinelai-app/bin/python"'
            in commands[1]
            and '-m pip_audit --path "$site" --strict'
            in commands[1],
            "dependency_audit_missing",
        )

    else:
        require(len(commands) == 1, "invalid_secret_scan_steps")

        command = commands[0]

        for required in (
            "set -euo pipefail",
            "sha256sum --check --strict",
            "git rev-list --count --all",
            'gitleaks" git',
            'gitleaks" dir',
            "--redact=100",
        ):
            require(required in command, "secret_scan_control_missing")

        require(
            "grep -Eq '[1-9][0-9]* commits? scanned' \"$tool_dir/history.log\""
            in command.splitlines(),
            "history_scan_verification_missing",
        )


def validate_step(job_id, step):
    require(isinstance(step, dict), "invalid_step")

    if "uses" in step:
        require(
            set(step) == {"name", "uses", "with"},
            "invalid_action_fields",
        )

        action = step["uses"]

        require(
            action in {CHECKOUT, SETUP_PYTHON},
            "unapproved_action",
        )

        if action == CHECKOUT:
            expected = {"persist-credentials": False}

            if job_id == "secret-scan":
                expected["fetch-depth"] = 0

            require(
                step["with"] == expected,
                "invalid_checkout_configuration",
            )

        else:
            require(
                step["with"] == {"python-version": "3.13"},
                "invalid_python_configuration",
            )

        return

    allowed = {"name", "run"}

    if job_id == "dependency-audit":
        allowed.add("shell")

    if job_id == "secret-scan":
        allowed.update({"shell", "env"})

    require(set(step) == allowed, "invalid_run_step_fields")

    command = step.get("run")

    require(
        isinstance(command, str) and bool(command.strip()),
        "invalid_command",
    )

    if job_id != "regression-tests":
        require(step["shell"] == "bash", "invalid_shell")

    prohibited = (
        "${{",
        "|| true",
        "set +e",
        "--ignore-vuln",
        "--exit-code 0",
        "--redact=0",
        "--fix",
    )

    require(
        not any(value in command for value in prohibited),
        "unsafe_command",
    )

    if job_id == "secret-scan":
        require(
            step["env"] == {
                "GITLEAKS_VERSION": "8.30.1",
                "GITLEAKS_SHA256": GITLEAKS_SHA256,
            },
            "invalid_scanner_configuration",
        )