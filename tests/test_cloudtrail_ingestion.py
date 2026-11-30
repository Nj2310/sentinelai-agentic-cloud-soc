"""Tests for bounded, read-only CloudTrail ingestion."""

import json
from datetime import timedelta
from unittest.mock import Mock, patch

import pytest

from botocore.exceptions import (
    ClientError,
    NoCredentialsError,
)

from src.aws_config import AWSConfig

from src.cloudtrail_ingestion import (
    CloudTrailIngestionError,
    create_cloudtrail_client,
    fetch_cloudtrail_events,
    normalize_cloudtrail_event,
)


def make_event(event_id="001", **overrides):
    record = {
        "eventID": event_id,
        "eventTime": "2026-11-29T10:00:00-06:00",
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

    record.update(overrides)

    return {
        "EventId": event_id,
        "CloudTrailEvent": json.dumps(record),
    }


@pytest.fixture
def aws_config():
    return AWSConfig(
        data_source="aws",
        lookback_hours=24,
        max_events=5,
    )


def test_synthetic_client_creation_blocked():
    with patch(
        "src.cloudtrail_ingestion.boto3.Session"
    ) as session:

        with pytest.raises(CloudTrailIngestionError):
            create_cloudtrail_client(AWSConfig())

        session.assert_not_called()


def test_synthetic_fetch_blocked():
    with patch(
        "src.cloudtrail_ingestion.create_cloudtrail_client"
    ) as create_client:

        with pytest.raises(CloudTrailIngestionError):
            fetch_cloudtrail_events(AWSConfig())

        create_client.assert_not_called()


def test_synthetic_injected_client_blocked():
    client = Mock()

    with pytest.raises(CloudTrailIngestionError):
        fetch_cloudtrail_events(
            AWSConfig(),
            client=client,
        )

    client.lookup_events.assert_not_called()


def test_secure_client_configuration():
    config = AWSConfig(
        data_source="aws",
        region="us-west-2",
        profile="sentinelai-readonly",
    )

    with patch(
        "src.cloudtrail_ingestion.boto3.Session"
    ) as session:

        client = create_cloudtrail_client(config)

        session.assert_called_once_with(
            region_name="us-west-2",
            profile_name="sentinelai-readonly",
        )

        assert client is session.return_value.client.return_value

        args, kwargs = (
            session.return_value.client.call_args
        )

        assert args == ("cloudtrail",)

        client_config = kwargs["config"]

        assert client_config.connect_timeout == 5
        assert client_config.read_timeout == 15
        assert client_config.retries["mode"] == "standard"
        assert client_config.retries["total_max_attempts"] == 3
        assert client_config.ignore_configured_endpoint_urls is True


def test_default_credential_provider_chain():
    config = AWSConfig(data_source="aws")

    with patch(
        "src.cloudtrail_ingestion.boto3.Session"
    ) as session:

        create_cloudtrail_client(config)

        session.assert_called_once_with(
            region_name="us-east-1",
        )


def test_client_initialization_failure(aws_config):
    with patch(
        "src.cloudtrail_ingestion.boto3.Session",
        side_effect=NoCredentialsError(),
    ):

        with pytest.raises(CloudTrailIngestionError):
            create_cloudtrail_client(aws_config)


def test_normalization_preserves_evidence():
    result = normalize_cloudtrail_event(make_event())

    assert result["eventID"] == "001"
    assert result["eventTime"] == "2026-11-29T16:00:00Z"
    assert result["eventSource"] == "signin.amazonaws.com"
    assert result["eventName"] == "ConsoleLogin"
    assert result["sourceIPAddress"] == "198.51.100.50"
    assert result["userIdentity"]["userName"] == "test-admin"
    assert result["responseElements"]["ConsoleLogin"] == "Failure"


@pytest.mark.parametrize(
    "event",
    [
        None,
        {},
        {"CloudTrailEvent": ""},
        {"CloudTrailEvent": "invalid-json"},
        {"CloudTrailEvent": "[]"},
        make_event(eventName=""),
        make_event(eventSource=None),
        make_event(eventTime="invalid"),
        make_event(eventTime="2026-11-29T16:00:00"),
        make_event(eventID="different-id"),
    ],
)
def test_invalid_event_rejected(event):
    with pytest.raises(CloudTrailIngestionError):
        normalize_cloudtrail_event(event)


def test_fixed_parameter_pagination(aws_config):
    client = Mock()

    client.lookup_events.side_effect = [
        {
            "Events": [
                make_event("001"),
                make_event("002"),
            ],
            "NextToken": "page2",
        },
        {
            "Events": [
                make_event("002"),
                make_event("003"),
            ],
            "NextToken": "page3",
        },
        {
            "Events": [
                make_event("004"),
                make_event("005"),
                make_event("006"),
            ],
            "NextToken": "page4",
        },
    ]

    with patch(
        "src.cloudtrail_ingestion.create_cloudtrail_client"
    ) as create_client:

        records = fetch_cloudtrail_events(
            aws_config,
            client=client,
        )

        create_client.assert_not_called()

    assert len(records) == 5

    assert [
        record["eventID"]
        for record in records
    ] == ["001", "002", "003", "004", "005"]

    assert client.lookup_events.call_count == 3

    requests = [
        call.kwargs
        for call in client.lookup_events.call_args_list
    ]

    assert [
        request["MaxResults"]
        for request in requests
    ] == [5, 5, 5]

    assert "NextToken" not in requests[0]
    assert requests[1]["NextToken"] == "page2"
    assert requests[2]["NextToken"] == "page3"

    base_request = requests[0]

    for request in requests:
        assert {
            key: value
            for key, value in request.items()
            if key != "NextToken"
        } == base_request

    assert (
        base_request["EndTime"]
        - base_request["StartTime"]
    ) == timedelta(hours=24)

    assert (
        base_request["StartTime"].utcoffset()
        == timedelta(0)
    )

    assert (
        base_request["EndTime"].utcoffset()
        == timedelta(0)
    )


def test_maximum_aws_page_size():
    config = AWSConfig(
        data_source="aws",
        max_events=500,
    )

    client = Mock()
    client.lookup_events.return_value = {
        "Events": [],
    }

    assert fetch_cloudtrail_events(
        config,
        client=client,
    ) == []

    assert (
        client.lookup_events.call_args.kwargs["MaxResults"]
        == 50
    )


def test_empty_successful_response(aws_config):
    client = Mock()
    client.lookup_events.return_value = {
        "Events": [],
    }

    assert fetch_cloudtrail_events(
        aws_config,
        client=client,
    ) == []

    assert client.lookup_events.call_count == 1


def test_repeated_pagination_token(aws_config):
    client = Mock()
    client.lookup_events.return_value = {
        "Events": [],
        "NextToken": "repeated-token",
    }

    with pytest.raises(CloudTrailIngestionError):
        fetch_cloudtrail_events(
            aws_config,
            client=client,
        )

    assert client.lookup_events.call_count == 2


@pytest.mark.parametrize("token", [123, "", " "])
def test_invalid_pagination_token(aws_config, token):
    client = Mock()
    client.lookup_events.return_value = {
        "Events": [],
        "NextToken": token,
    }

    with pytest.raises(CloudTrailIngestionError):
        fetch_cloudtrail_events(
            aws_config,
            client=client,
        )


def test_pagination_safety_limit(aws_config):
    client = Mock()

    client.lookup_events.side_effect = [
        {
            "Events": [],
            "NextToken": "page2",
        },
        {
            "Events": [],
            "NextToken": "page3",
        },
    ]

    with patch(
        "src.cloudtrail_ingestion.MAX_PAGES",
        2,
    ):

        with pytest.raises(CloudTrailIngestionError):
            fetch_cloudtrail_events(
                aws_config,
                client=client,
            )

    assert client.lookup_events.call_count == 2


@pytest.mark.parametrize(
    "response",
    [
        None,
        {},
        {"Events": "invalid"},
        {"Events": [make_event()] * 6},
    ],
)
def test_invalid_api_response(aws_config, response):
    client = Mock()
    client.lookup_events.return_value = response

    with pytest.raises(CloudTrailIngestionError):
        fetch_cloudtrail_events(
            aws_config,
            client=client,
        )


@pytest.mark.parametrize(
    "error",
    [
        NoCredentialsError(),
        ClientError(
            {
                "Error": {
                    "Code": "AccessDeniedException",
                    "Message": "Sensitive diagnostic detail",
                },
            },
            "LookupEvents",
        ),
        ClientError(
            {
                "Error": {
                    "Code": "ThrottlingException",
                    "Message": "Request throttled",
                },
            },
            "LookupEvents",
        ),
    ],
)
def test_api_failure_is_sanitized(aws_config, error):
    client = Mock()
    client.lookup_events.side_effect = error

    with pytest.raises(
        CloudTrailIngestionError
    ) as exception:

        fetch_cloudtrail_events(
            aws_config,
            client=client,
        )

    assert type(error).__name__ in str(exception.value)

    assert (
        "Sensitive diagnostic detail"
        not in str(exception.value)
    )


def test_partial_results_not_returned_on_failure(aws_config):
    client = Mock()

    client.lookup_events.side_effect = [
        {
            "Events": [make_event("001")],
            "NextToken": "page2",
        },
        NoCredentialsError(),
    ]

    with pytest.raises(CloudTrailIngestionError):
        fetch_cloudtrail_events(
            aws_config,
            client=client,
        )

    assert client.lookup_events.call_count == 2