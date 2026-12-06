"""Tests for file-based and in-memory CloudTrail parsers."""

from unittest.mock import patch

import pytest

from src.cloudtrail_parser import (
    CloudTrailParsingError,
    parse_cloudtrail_logs,
)

from src.iam_parser import (
    IAMParsingError,
    parse_iam_events,
)


def make_login(**overrides):
    record = {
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

    return record


def make_iam(**overrides):
    record = {
        "eventTime": "2026-11-29T16:00:00Z",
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

    record.update(overrides)

    return record


def test_synthetic_login_compatibility():
    events = parse_cloudtrail_logs()

    assert len(events) == 6


def test_synthetic_iam_compatibility():
    events = parse_iam_events()

    assert len(events) == 2

    assert all(
        event["outcome"] == "success"
        for event in events
    )


def test_in_memory_login_parsing():
    records = [
        make_login(),
        make_iam(),
    ]

    with patch("builtins.open") as mock_open:
        events = parse_cloudtrail_logs(
            records=records,
        )

        mock_open.assert_not_called()

    assert events == [
        {
            "timestamp": "2026-11-29 16:00:00",
            "source_ip": "198.51.100.50",
            "username": "test-admin",
            "status": "Failure",
        }
    ]


def test_in_memory_iam_parsing():
    records = [
        make_login(),
        make_iam(),
    ]

    with patch("builtins.open") as mock_open:
        events = parse_iam_events(
            records=records,
        )

        mock_open.assert_not_called()

    assert events == [
        {
            "timestamp": "2026-11-29T16:00:00Z",
            "event_name": "CreateAccessKey",
            "source_ip": "198.51.100.75",
            "actor": "test-user",
            "actor_type": None,
            "actor_arn": None,
            "target_user": "test-user",
            "target_role": None,
            "target_group": None,
            "policy_arn": None,
            "policy_name": None,
            "policy_version": None,
            "set_as_default": None,
            "outcome": "unknown",
            "error_code": None,
        }
    ]


def test_in_memory_successful_iam_parsing():
    actor_arn = (
        "arn:aws:iam::123456789012:user/test-user"
    )

    record = make_iam(
        userIdentity={
            "type": "IAMUser",
            "userName": "test-user",
            "arn": actor_arn,
        },
        responseElements={
            "accessKey": {
                "userName": "test-user",
                "status": "Active",
            },
        },
    )

    with patch("builtins.open") as mock_open:
        events = parse_iam_events(records=[record])

        mock_open.assert_not_called()

    assert len(events) == 1

    event = events[0]

    assert len(event) == 15
    assert event["actor"] == "test-user"
    assert event["actor_type"] == "IAMUser"
    assert event["actor_arn"] == actor_arn
    assert event["target_user"] == "test-user"
    assert event["outcome"] == "success"
    assert event["error_code"] is None


@pytest.mark.parametrize(
    "parser",
    [
        parse_cloudtrail_logs,
        parse_iam_events,
    ],
)
def test_empty_records_never_trigger_file_fallback(parser):
    with patch("builtins.open") as mock_open:
        assert parser(records=[]) == []

        mock_open.assert_not_called()


@pytest.mark.parametrize(
    "records",
    [
        {},
        [None],
        [make_login(eventTime=None)],
        [make_login(eventTime="invalid")],
        [make_login(eventTime="2026-11-29T16:00:00")],
        [make_login(userIdentity="invalid")],
        [make_login(responseElements=[])],
        [make_login(sourceIPAddress=123)],
    ],
)
def test_invalid_login_records(records):
    with pytest.raises(CloudTrailParsingError):
        parse_cloudtrail_logs(records=records)


@pytest.mark.parametrize(
    "records",
    [
        {},
        [None],
        [make_iam(eventTime=None)],
        [make_iam(eventTime="invalid")],
        [make_iam(eventTime="2026-11-29T16:00:00")],
        [make_iam(userIdentity="invalid")],
        [make_iam(requestParameters=[])],
        [make_iam(sourceIPAddress=123)],
        [make_iam(responseElements=[])],
    ],
)
def test_invalid_iam_records(records):
    with pytest.raises(IAMParsingError):
        parse_iam_events(records=records)


def test_missing_optional_login_identity():
    events = parse_cloudtrail_logs(
        records=[
            make_login(
                userIdentity=None,
                responseElements=None,
            )
        ]
    )

    assert events[0]["username"] is None
    assert events[0]["status"] is None


def test_missing_optional_iam_identity():
    events = parse_iam_events(
        records=[
            make_iam(
                userIdentity=None,
                requestParameters=None,
            )
        ]
    )

    assert events[0]["actor"] is None
    assert events[0]["actor_type"] is None
    assert events[0]["actor_arn"] is None
    assert events[0]["target_user"] is None
    assert events[0]["outcome"] == "unknown"


def test_unrelated_events_filtered():
    records = [
        {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "DescribeInstances",
        }
    ]

    assert parse_cloudtrail_logs(records=records) == []
    assert parse_iam_events(records=records) == []