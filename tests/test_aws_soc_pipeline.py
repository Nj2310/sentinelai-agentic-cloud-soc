"""Tests for AWS SOC integration and evidence isolation."""

import json
from unittest.mock import patch

import pytest

from src.aws_config import AWSConfig
from src.cloudtrail_ingestion import CloudTrailIngestionError

from src.soc_pipeline import (
    investigate_alert,
    run_soc_pipeline,
)


@pytest.fixture
def aws_config():
    return AWSConfig(
        data_source="aws",
        region="us-east-1",
        lookback_hours=24,
        max_events=100,
    )


@pytest.fixture
def aws_records():
    records = []

    for index in range(5):
        records.append(
            {
                "eventID": f"login-{index}",
                "eventTime": (
                    f"2026-11-29T16:0{index}:00Z"
                ),
                "eventSource": "signin.amazonaws.com",
                "eventName": "ConsoleLogin",
                "sourceIPAddress": "198.51.100.50",
                "userIdentity": {
                    "userName": "test-admin",
                },
                "responseElements": {
                    "ConsoleLogin": "Failure",
                },
            }
        )

    records.append(
        {
            "eventID": "iam-001",
            "eventTime": "2026-11-29T17:00:00Z",
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey",
            "sourceIPAddress": "198.51.100.75",
            "userIdentity": {
                "userName": "test-user",
            },
            "requestParameters": {
                "userName": "test-user",
            },
        }
    )

    return records


def test_aws_pipeline_integration(
    aws_config,
    aws_records,
    tmp_path,
):
    output_path = tmp_path / "soc_results.json"
    audit_path = tmp_path / "audit.jsonl"

    with (
        patch(
            "src.soc_pipeline.fetch_cloudtrail_events",
            return_value=aws_records,
        ) as fetch,
        patch(
            "src.soc_pipeline.run_agentic_investigation"
        ) as workflow,
    ):

        results = run_soc_pipeline(
            config=aws_config,
            output_path=output_path,
            audit_file_path=audit_path,
        )

        fetch.assert_called_once_with(aws_config)
        workflow.assert_not_called()

    assert results["data_source"] == "Live AWS CloudTrail logs"

    assert results["event_counts"] == {
        "login_events": 5,
        "iam_events": 1,
    }

    assert results["summary"]["total_alerts"] == 2
    assert results["summary"]["high_severity_alerts"] == 1
    assert results["summary"]["medium_severity_alerts"] == 1
    assert results["summary"]["manual_review_required"] == 2
    assert results["summary"]["completed_investigations"] == 0

    assert results["source_metadata"]["mode"] == "aws"
    assert results["source_metadata"]["retrieved_records"] == 6
    assert results["source_metadata"]["region"] == "us-east-1"

    assert (
        results["source_metadata"]["investigation_policy"]
        == "manual_review_only"
    )

    assert all(
        result["status"] == "manual_review_required"
        for result in results["investigations"]
    )

    assert all(
        result["tool_execution"] is None
        for result in results["investigations"]
    )

    assert output_path.exists()
    assert not audit_path.exists()

    saved = json.loads(
        output_path.read_text(encoding="utf-8")
    )

    assert saved == results
    assert not output_path.with_suffix(".tmp").exists()


def test_both_parsers_receive_same_records(
    aws_config,
    aws_records,
    tmp_path,
):
    with (
        patch(
            "src.soc_pipeline.fetch_cloudtrail_events",
            return_value=aws_records,
        ) as fetch,
        patch(
            "src.soc_pipeline.parse_cloudtrail_logs",
            return_value=[],
        ) as login_parser,
        patch(
            "src.soc_pipeline.parse_iam_events",
            return_value=[],
        ) as iam_parser,
    ):

        run_soc_pipeline(
            config=aws_config,
            output_path=tmp_path / "results.json",
        )

        fetch.assert_called_once_with(aws_config)

        login_parser.assert_called_once_with(
            records=aws_records,
        )

        iam_parser.assert_called_once_with(
            records=aws_records,
        )

        assert (
            login_parser.call_args.kwargs["records"]
            is iam_parser.call_args.kwargs["records"]
        )


def test_empty_aws_results_no_synthetic_fallback(
    aws_config,
    tmp_path,
):
    with (
        patch(
            "src.soc_pipeline.fetch_cloudtrail_events",
            return_value=[],
        ),
        patch(
            "src.soc_pipeline.run_agentic_investigation"
        ) as workflow,
    ):

        results = run_soc_pipeline(
            config=aws_config,
            output_path=tmp_path / "results.json",
        )

        workflow.assert_not_called()

    assert results["event_counts"]["login_events"] == 0
    assert results["event_counts"]["iam_events"] == 0
    assert results["summary"]["total_alerts"] == 0
    assert results["source_metadata"]["mode"] == "aws"


def test_ingestion_failure_prevents_fallback(
    aws_config,
    tmp_path,
):
    output_path = tmp_path / "results.json"

    with (
        patch(
            "src.soc_pipeline.fetch_cloudtrail_events",
            side_effect=CloudTrailIngestionError(
                "Mock AWS failure"
            ),
        ),
        patch(
            "src.soc_pipeline.parse_cloudtrail_logs"
        ) as login_parser,
        patch(
            "src.soc_pipeline.parse_iam_events"
        ) as iam_parser,
        patch(
            "src.soc_pipeline.run_agentic_investigation"
        ) as workflow,
    ):

        with pytest.raises(CloudTrailIngestionError):
            run_soc_pipeline(
                config=aws_config,
                output_path=output_path,
            )

        login_parser.assert_not_called()
        iam_parser.assert_not_called()
        workflow.assert_not_called()

    assert not output_path.exists()


def test_failed_ingestion_preserves_previous_snapshot(
    aws_config,
    tmp_path,
):
    output_path = tmp_path / "results.json"

    previous_snapshot = {
        "run_id": "previous-run",
        "data_source": "Synthetic AWS CloudTrail logs",
    }

    output_path.write_text(
        json.dumps(previous_snapshot),
        encoding="utf-8",
    )

    with patch(
        "src.soc_pipeline.fetch_cloudtrail_events",
        side_effect=CloudTrailIngestionError(
            "Mock AWS failure"
        ),
    ):

        with pytest.raises(CloudTrailIngestionError):
            run_soc_pipeline(
                config=aws_config,
                output_path=output_path,
            )

    saved = json.loads(
        output_path.read_text(encoding="utf-8")
    )

    assert saved == previous_snapshot


def test_invalid_ingestion_collection_rejected(
    aws_config,
    tmp_path,
):
    with patch(
        "src.soc_pipeline.fetch_cloudtrail_events",
        return_value=None,
    ):

        with pytest.raises(ValueError):
            run_soc_pipeline(
                config=aws_config,
                output_path=tmp_path / "results.json",
            )


def test_event_limit_metadata(
    aws_records,
    tmp_path,
):
    config = AWSConfig(
        data_source="aws",
        max_events=6,
    )

    with patch(
        "src.soc_pipeline.fetch_cloudtrail_events",
        return_value=aws_records,
    ):

        results = run_soc_pipeline(
            config=config,
            output_path=tmp_path / "results.json",
        )

    assert (
        results["source_metadata"]["event_limit_reached"]
        is True
    )


@pytest.mark.parametrize(
    "alert_type",
    [
        "BRUTE_FORCE",
        "IAM_SELF_ACCESS_KEY_CREATION",
    ],
)
def test_live_alerts_never_execute_ai_workflow(
    alert_type,
    tmp_path,
):
    alert = {
        "alert_id": "test-alert",
        "alert_type": alert_type,
        "severity": "HIGH",
        "source_ip": "198.51.100.50",
    }

    with patch(
        "src.soc_pipeline.run_agentic_investigation"
    ) as workflow:

        result = investigate_alert(
            alert,
            tmp_path / "audit.jsonl",
            data_source="aws",
        )

        workflow.assert_not_called()

    assert result["status"] == "manual_review_required"
    assert result["selection"] is None
    assert result["tool_execution"] is None
    assert result["investigation_state"] is None


def test_synthetic_mode_never_calls_aws(tmp_path):
    with (
        patch(
            "src.soc_pipeline.fetch_cloudtrail_events"
        ) as fetch,
        patch(
            "src.soc_pipeline.run_agentic_investigation",
            return_value={
                "status": "completed",
            },
        ) as workflow,
    ):

        results = run_soc_pipeline(
            config=AWSConfig(),
            output_path=tmp_path / "results.json",
            audit_file_path=tmp_path / "audit.jsonl",
        )

        fetch.assert_not_called()
        workflow.assert_called_once()

    assert (
        results["data_source"]
        == "Synthetic AWS CloudTrail logs"
    )

    assert results["source_metadata"]["mode"] == "synthetic"
    assert results["summary"]["total_alerts"] == 2
    assert results["summary"]["completed_investigations"] == 1


def test_invalid_pipeline_configuration(tmp_path):
    with pytest.raises(TypeError):
        run_soc_pipeline(
            config={},
            output_path=tmp_path / "results.json",
        )