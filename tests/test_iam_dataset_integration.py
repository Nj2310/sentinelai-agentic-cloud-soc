"""Security regression tests for dataset configuration and SOC integration."""

import json
from collections import Counter
from unittest.mock import patch

import pytest

from src.aws_config import (
    AWSConfig,
    AWSConfigurationError,
    load_aws_config,
)

from src.soc_pipeline import (
    build_iam_summary,
    run_soc_pipeline,
)


# ==========================================================
# 1. Environment isolation
# ==========================================================


@pytest.fixture(autouse=True)
def isolate_configuration_environment(monkeypatch):
    """Prevent workstation configuration from affecting tests."""

    variables = (
        "SENTINELAI_DATA_SOURCE",
        "SENTINELAI_SYNTHETIC_DATASET",
        "SENTINELAI_AWS_REGION",
        "SENTINELAI_AWS_PROFILE",
        "SENTINELAI_AWS_LOOKBACK_HOURS",
        "SENTINELAI_AWS_MAX_EVENTS",
    )

    for variable in variables:

        monkeypatch.delenv(
            variable,
            raising=False,
        )


# ==========================================================
# 2. Secure dataset configuration
# ==========================================================


def test_default_dataset_configuration():

    config = AWSConfig()

    assert config.data_source == "synthetic"
    assert config.synthetic_dataset == "baseline"
    assert config.aws_enabled is False


@pytest.mark.parametrize(
    "dataset",
    ["baseline", "advanced"],
)
def test_supported_synthetic_datasets(dataset):

    config = AWSConfig(
        data_source="synthetic",
        synthetic_dataset=dataset,
    )

    assert config.synthetic_dataset == dataset
    assert config.aws_enabled is False


@pytest.mark.parametrize(
    "dataset",
    [
        "",
        "unknown",
        None,
        123,
        [],
        "../advanced",
        "../../credentials",
        "data/cloudtrail/iam/iam_advanced_events.json",
        "C:\\Users\\test\\credentials.json",
        "/etc/passwd",
    ],
)
def test_invalid_dataset_configuration_rejected(dataset):

    with pytest.raises(AWSConfigurationError):

        AWSConfig(
            synthetic_dataset=dataset,
        )


def test_aws_mode_baseline_configuration():

    config = AWSConfig(
        data_source="aws",
        synthetic_dataset="baseline",
    )

    assert config.aws_enabled is True


def test_aws_mode_rejects_advanced_synthetic_dataset():

    with pytest.raises(AWSConfigurationError):

        AWSConfig(
            data_source="aws",
            synthetic_dataset="advanced",
        )


# ==========================================================
# 3. Environment-based configuration
# ==========================================================


def test_environment_default_dataset():

    config = load_aws_config()

    assert config.data_source == "synthetic"
    assert config.synthetic_dataset == "baseline"


def test_environment_dataset_normalization(monkeypatch):

    monkeypatch.setenv(
        "SENTINELAI_SYNTHETIC_DATASET",
        " ADVANCED ",
    )

    config = load_aws_config()

    assert config.synthetic_dataset == "advanced"
    assert config.aws_enabled is False


@pytest.mark.parametrize(
    "dataset",
    [
        "invalid",
        "../advanced",
        "",
    ],
)
def test_invalid_environment_dataset_rejected(
    monkeypatch,
    dataset,
):

    monkeypatch.setenv(
        "SENTINELAI_SYNTHETIC_DATASET",
        dataset,
    )

    with pytest.raises(AWSConfigurationError):

        load_aws_config()


def test_environment_aws_dataset_conflict(monkeypatch):

    monkeypatch.setenv(
        "SENTINELAI_DATA_SOURCE",
        "aws",
    )

    monkeypatch.setenv(
        "SENTINELAI_SYNTHETIC_DATASET",
        "advanced",
    )

    with pytest.raises(AWSConfigurationError):

        load_aws_config()


# ==========================================================
# 4. IAM summary construction
# ==========================================================


def test_empty_iam_summary():

    summary = build_iam_summary([], [])

    assert summary == {
        "total_iam_events": 0,
        "total_iam_alerts": 0,
        "high_severity_alerts": 0,
        "medium_severity_alerts": 0,
        "operation_counts": {},
        "outcome_counts": {
            "success": 0,
            "failure": 0,
            "unknown": 0,
        },
        "finding_counts": {},
    }


def test_iam_summary_separates_events_and_findings():

    events = [
        {
            "event_name": "CreateAccessKey",
            "outcome": "success",
        },
        {
            "event_name": "CreateAccessKey",
            "outcome": "success",
        },
        {
            "event_name": "AttachUserPolicy",
            "outcome": "failure",
        },
        {
            "event_name": "UpdateAssumeRolePolicy",
            "outcome": "unknown",
        },
    ]

    alerts = [
        {
            "alert_type": "IAM_SELF_ACCESS_KEY_CREATION",
            "severity": "MEDIUM",
        },
        {
            "alert_type": "IAM_OPERATION_FAILED",
            "severity": "MEDIUM",
        },
        {
            "alert_type": "IAM_OPERATION_OUTCOME_UNKNOWN",
            "severity": "MEDIUM",
        },
    ]

    summary = build_iam_summary(events, alerts)

    assert summary["total_iam_events"] == 4
    assert summary["total_iam_alerts"] == 3
    assert summary["high_severity_alerts"] == 0
    assert summary["medium_severity_alerts"] == 3

    assert summary["operation_counts"] == {
        "CreateAccessKey": 2,
        "AttachUserPolicy": 1,
        "UpdateAssumeRolePolicy": 1,
    }

    assert summary["outcome_counts"] == {
        "success": 2,
        "failure": 1,
        "unknown": 1,
    }

    assert sum(
        summary["finding_counts"].values()
    ) == 3


def test_iam_summary_invalid_outcome_counted_as_unknown():

    events = [
        {
            "event_name": "CreateAccessKey",
            "outcome": "invalid",
        },
        {
            "event_name": "CreateAccessKey",
        },
    ]

    summary = build_iam_summary(events, [])

    assert summary["outcome_counts"] == {
        "success": 0,
        "failure": 0,
        "unknown": 2,
    }


# ==========================================================
# 5. Synthetic dataset pipeline integration
# ==========================================================


@pytest.fixture
def mocked_investigation():
    """Represent a successful controlled investigation."""

    return {
        "status": "completed",
        "selection": {
            "tool_name": "lookup_login_activity",
            "parameters": {
                "source_ip": "198.51.100.50",
            },
        },
        "tool_execution": {
            "status": "success",
            "execution_backend": "mcp_stdio",
            "result": {
                "event_count": 5,
            },
        },
        "investigation_state": {
            "tool_attempts": 1,
            "max_tool_calls": 1,
            "audit_persistence": {
                "status": "success",
            },
        },
    }


@pytest.mark.parametrize(
    (
        "dataset,iam_events,iam_findings,"
        "total_alerts,high_alerts,medium_alerts"
    ),
    [
        ("baseline", 2, 1, 2, 1, 1),
        ("advanced", 14, 13, 14, 6, 8),
    ],
)
def test_synthetic_dataset_pipeline(
    tmp_path,
    mocked_investigation,
    dataset,
    iam_events,
    iam_findings,
    total_alerts,
    high_alerts,
    medium_alerts,
):

    output_path = tmp_path / "soc_results.json"
    audit_path = tmp_path / "audit.jsonl"

    config = AWSConfig(
        data_source="synthetic",
        synthetic_dataset=dataset,
    )

    with (
        patch(
            "src.soc_pipeline.fetch_cloudtrail_events"
        ) as mock_fetch,
        patch(
            "src.soc_pipeline.run_agentic_investigation",
            return_value=mocked_investigation,
        ) as mock_workflow,
    ):

        results = run_soc_pipeline(
            output_path=output_path,
            audit_file_path=audit_path,
            config=config,
        )

        mock_fetch.assert_not_called()
        mock_workflow.assert_called_once()

        investigated_alert = (
            mock_workflow.call_args.kwargs["alert"]
        )

        assert (
            investigated_alert["alert_type"]
            == "BRUTE_FORCE"
        )

    assert results["schema_version"] == "1.1"

    assert results["source_metadata"]["mode"] == "synthetic"

    assert (
        results["source_metadata"]["synthetic_dataset"]
        == dataset
    )

    assert (
        results["source_metadata"]["investigation_policy"]
        == "controlled_read_only"
    )

    assert results["event_counts"]["login_events"] == 6
    assert results["event_counts"]["iam_events"] == iam_events

    summary = results["summary"]

    assert summary["total_alerts"] == total_alerts
    assert summary["high_severity_alerts"] == high_alerts
    assert summary["medium_severity_alerts"] == medium_alerts
    assert summary["completed_investigations"] == 1
    assert summary["manual_review_required"] == iam_findings
    assert summary["failed_investigations"] == 0
    assert summary["no_tool_selected"] == 0
    assert summary["audit_persistence_failures"] == 0

    iam_summary = results["iam_summary"]

    assert iam_summary["total_iam_events"] == iam_events
    assert iam_summary["total_iam_alerts"] == iam_findings

    iam_alerts = [
        alert
        for alert in results["alerts"]
        if alert["alert_type"].startswith("IAM_")
    ]

    assert len(iam_alerts) == iam_findings

    investigation_by_id = {
        item["alert_id"]: item
        for item in results["investigations"]
    }

    assert len(investigation_by_id) == total_alerts

    for alert in iam_alerts:

        investigation = investigation_by_id[
            alert["alert_id"]
        ]

        assert (
            investigation["status"]
            == "manual_review_required"
        )

        assert investigation["selection"] is None
        assert investigation["tool_execution"] is None
        assert investigation["investigation_state"] is None

    saved_results = json.loads(
        output_path.read_text(encoding="utf-8")
    )

    assert saved_results == results
    assert not output_path.with_suffix(".tmp").exists()

    # The workflow is mocked, so no actual audit file
    # should have been created by this integration test.

    assert not audit_path.exists()


# ==========================================================
# 6. Advanced IAM evidence propagation
# ==========================================================


def test_advanced_pipeline_preserves_security_evidence(
    tmp_path,
    mocked_investigation,
):

    config = AWSConfig(
        data_source="synthetic",
        synthetic_dataset="advanced",
    )

    with (
        patch(
            "src.soc_pipeline.fetch_cloudtrail_events"
        ) as mock_fetch,
        patch(
            "src.soc_pipeline.run_agentic_investigation",
            return_value=mocked_investigation,
        ) as mock_workflow,
    ):

        results = run_soc_pipeline(
            output_path=tmp_path / "soc_results.json",
            audit_file_path=tmp_path / "audit.jsonl",
            config=config,
        )

        mock_fetch.assert_not_called()
        mock_workflow.assert_called_once()

    iam_summary = results["iam_summary"]

    assert iam_summary["total_iam_events"] == 14
    assert iam_summary["total_iam_alerts"] == 13
    assert iam_summary["high_severity_alerts"] == 5
    assert iam_summary["medium_severity_alerts"] == 8

    assert iam_summary["outcome_counts"] == {
        "success": 12,
        "failure": 1,
        "unknown": 1,
    }

    assert len(iam_summary["operation_counts"]) == 9
    assert len(iam_summary["finding_counts"]) == 12

    iam_alerts = [
        alert
        for alert in results["alerts"]
        if alert["alert_type"].startswith("IAM_")
    ]

    assert Counter(
        alert["mitre_attack"]
        for alert in iam_alerts
    ) == {
        "T1098.001": 2,
        "T1098.003": 8,
        "T1098": 1,
        None: 2,
    }

    version_alerts = [
        alert
        for alert in iam_alerts
        if alert["event_name"] in {
            "CreatePolicyVersion",
            "SetDefaultPolicyVersion",
        }
    ]

    assert [
        alert["policy_version"]
        for alert in version_alerts
    ] == ["v2", "v3", "v2"]

    assert [
        alert["set_as_default"]
        for alert in version_alerts
    ] == [False, True, None]

    for alert in iam_alerts:

        assert alert["status"] == "needs_investigation"

        if alert["outcome"] != "success":

            assert alert["mitre_attack"] is None

    serialized = json.dumps(results)

    for prohibited_field in (
        '"secretAccessKey"',
        '"accessKeyId"',
        '"policyDocument"',
        '"responseElements"',
        '"requestParameters"',
    ):

        assert prohibited_field not in serialized


# ==========================================================
# 7. AWS source isolation
# ==========================================================


def test_aws_iam_evidence_requires_manual_review(tmp_path):

    config = AWSConfig(
        data_source="aws",
        synthetic_dataset="baseline",
    )

    records = [
        {
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey",
            "eventTime": "2026-12-05T15:00:00Z",
            "sourceIPAddress": "198.51.100.75",
            "userIdentity": {
                "type": "IAMUser",
                "userName": "test-user",
            },
            "requestParameters": {
                "userName": "test-user",
            },
            "responseElements": {
                "accessKey": {
                    "userName": "test-user",
                    "status": "Active",
                },
            },
        }
    ]

    with (
        patch(
            "src.soc_pipeline.fetch_cloudtrail_events",
            return_value=records,
        ) as mock_fetch,
        patch(
            "src.soc_pipeline.run_agentic_investigation"
        ) as mock_workflow,
    ):

        results = run_soc_pipeline(
            output_path=tmp_path / "soc_results.json",
            audit_file_path=tmp_path / "audit.jsonl",
            config=config,
        )

        mock_fetch.assert_called_once()
        mock_workflow.assert_not_called()

    assert results["source_metadata"]["mode"] == "aws"

    assert (
        results["source_metadata"]["investigation_policy"]
        == "manual_review_only"
    )

    assert results["event_counts"]["login_events"] == 0
    assert results["event_counts"]["iam_events"] == 1

    assert results["summary"]["total_alerts"] == 1
    assert results["summary"]["completed_investigations"] == 0
    assert results["summary"]["manual_review_required"] == 1

    alert = results["alerts"][0]

    assert (
        alert["alert_type"]
        == "IAM_SELF_ACCESS_KEY_CREATION"
    )

    assert alert["outcome"] == "success"
    assert alert["mitre_attack"] == "T1098.001"

    investigation = results["investigations"][0]

    assert (
        investigation["status"]
        == "manual_review_required"
    )

    assert investigation["selection"] is None
    assert investigation["tool_execution"] is None
    assert investigation["investigation_state"] is None

    assert not (tmp_path / "audit.jsonl").exists()