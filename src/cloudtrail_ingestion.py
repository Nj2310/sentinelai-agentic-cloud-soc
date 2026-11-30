"""
SentinelAI - AWS CloudTrail Ingestion

Provides bounded, read-only retrieval of AWS CloudTrail
management events using the AWS SDK credential provider chain.
"""

import json
from datetime import datetime, timedelta, timezone

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from src.aws_config import AWSConfig


MAX_PAGE_SIZE = 50
MAX_PAGES = 200
CONNECT_TIMEOUT_SECONDS = 5
READ_TIMEOUT_SECONDS = 15
MAX_API_ATTEMPTS = 3


class CloudTrailIngestionError(RuntimeError):
    """Raised when CloudTrail ingestion fails."""


def create_cloudtrail_client(config: AWSConfig):
    """Create a CloudTrail client only when AWS mode is enabled."""

    if not config.aws_enabled:
        raise CloudTrailIngestionError(
            "AWS ingestion is disabled. "
            "Explicit AWS mode activation is required."
        )

    try:
        session_options = {
            "region_name": config.region,
        }

        if config.profile is not None:
            session_options["profile_name"] = config.profile

        session = boto3.Session(**session_options)

        client_config = Config(
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            read_timeout=READ_TIMEOUT_SECONDS,
            retries={
                "mode": "standard",
                "total_max_attempts": MAX_API_ATTEMPTS,
            },
            ignore_configured_endpoint_urls=True,
        )

        return session.client(
            "cloudtrail",
            config=client_config,
        )

    except (BotoCoreError, ClientError) as error:
        raise CloudTrailIngestionError(
            f"CloudTrail client initialization failed "
            f"({type(error).__name__})."
        ) from None


def normalize_cloudtrail_event(event: dict) -> dict:
    """Extract and validate the original CloudTrail event."""

    if not isinstance(event, dict):
        raise CloudTrailIngestionError(
            "Invalid CloudTrail event structure."
        )

    raw_event = event.get("CloudTrailEvent")

    if not isinstance(raw_event, str) or not raw_event.strip():
        raise CloudTrailIngestionError(
            "CloudTrail event payload is missing or invalid."
        )

    try:
        record = json.loads(raw_event)

    except json.JSONDecodeError:
        raise CloudTrailIngestionError(
            "CloudTrail event contains invalid JSON."
        ) from None

    if not isinstance(record, dict):
        raise CloudTrailIngestionError(
            "CloudTrail event payload must be a JSON object."
        )

    required_fields = (
        "eventID",
        "eventTime",
        "eventSource",
        "eventName",
    )

    for field in required_fields:
        value = record.get(field)

        if not isinstance(value, str) or not value.strip():
            raise CloudTrailIngestionError(
                f"CloudTrail event is missing a valid {field}."
            )

    try:
        event_time = datetime.fromisoformat(
            record["eventTime"].replace("Z", "+00:00")
        )

        if event_time.tzinfo is None:
            raise ValueError("Missing timezone")

        normalized_time = (
            event_time.astimezone(timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )

    except (ValueError, OverflowError):
        raise CloudTrailIngestionError(
            "CloudTrail event contains an invalid timestamp."
        ) from None

    if event.get("EventId") != record["eventID"]:
        raise CloudTrailIngestionError(
            "CloudTrail event identifier mismatch."
        )

    record["eventTime"] = normalized_time

    return record


def fetch_cloudtrail_events(
    config: AWSConfig,
    client=None,
) -> list[dict]:
    """Retrieve CloudTrail events with bounded pagination."""

    if not config.aws_enabled:
        raise CloudTrailIngestionError(
            "AWS ingestion is disabled."
        )

    if client is None:
        client = create_cloudtrail_client(config)

    end_time = datetime.now(timezone.utc)

    start_time = end_time - timedelta(
        hours=config.lookback_hours
    )

    # Keep request parameters consistent across all pages.
    # Only NextToken changes between pagination requests.

    page_size = min(
        MAX_PAGE_SIZE,
        config.max_events,
    )

    base_request = {
        "StartTime": start_time,
        "EndTime": end_time,
        "MaxResults": page_size,
    }

    records = []
    seen_event_ids = set()
    seen_tokens = set()

    next_token = None
    pages_retrieved = 0

    while len(records) < config.max_events:

        if pages_retrieved >= MAX_PAGES:
            raise CloudTrailIngestionError(
                "CloudTrail pagination safety limit exceeded."
            )

        request = dict(base_request)

        if next_token is not None:
            request["NextToken"] = next_token

        try:
            response = client.lookup_events(**request)

        except (BotoCoreError, ClientError) as error:
            raise CloudTrailIngestionError(
                f"CloudTrail event retrieval failed "
                f"({type(error).__name__})."
            ) from None

        pages_retrieved += 1

        if not isinstance(response, dict):
            raise CloudTrailIngestionError(
                "Invalid CloudTrail API response."
            )

        events = response.get("Events")

        if not isinstance(events, list):
            raise CloudTrailIngestionError(
                "Invalid CloudTrail events collection."
            )

        if len(events) > page_size:
            raise CloudTrailIngestionError(
                "CloudTrail response exceeded requested page size."
            )

        for event in events:

            record = normalize_cloudtrail_event(event)

            event_id = record["eventID"]

            if event_id in seen_event_ids:
                continue

            seen_event_ids.add(event_id)
            records.append(record)

            # Enforce the configured unique-event limit
            # independently of the AWS API page size.

            if len(records) >= config.max_events:
                break

        if len(records) >= config.max_events:
            break

        next_token = response.get("NextToken")

        if next_token is None:
            break

        if (
            not isinstance(next_token, str)
            or not next_token.strip()
        ):
            raise CloudTrailIngestionError(
                "Invalid CloudTrail pagination token."
            )

        if next_token in seen_tokens:
            raise CloudTrailIngestionError(
                "Repeated CloudTrail pagination token detected."
            )

        seen_tokens.add(next_token)

    return records