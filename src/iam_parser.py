"""
SentinelAI - AWS IAM Event Parser

Supports synthetic file-based CloudTrail logs and
in-memory IAM records retrieved through AWS CloudTrail ingestion.
"""

import json
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

IAM_LOG_FILE = (
    PROJECT_ROOT
    / "data"
    / "cloudtrail"
    / "iam"
    / "iam_access_key_events.json"
)


class IAMParsingError(ValueError):
    """Raised when IAM records cannot be safely parsed."""


def parse_iam_records(records):
    """Extract normalized IAM CreateAccessKey events."""

    if not isinstance(records, list):
        raise IAMParsingError(
            "IAM records must be a list."
        )

    iam_events = []

    for record in records:

        if not isinstance(record, dict):
            raise IAMParsingError(
                "Invalid IAM record structure."
            )

        if (
            record.get("eventSource") != "iam.amazonaws.com"
            or record.get("eventName") != "CreateAccessKey"
        ):
            continue

        raw_timestamp = record.get("eventTime")

        if not isinstance(raw_timestamp, str):
            raise IAMParsingError(
                "IAM event is missing a valid timestamp."
            )

        try:
            event_time = datetime.fromisoformat(
                raw_timestamp.replace("Z", "+00:00")
            )

            if event_time.tzinfo is None:
                raise ValueError("Missing timezone")

        except (ValueError, OverflowError):
            raise IAMParsingError(
                "IAM event contains an invalid timestamp."
            ) from None

        user_identity = record.get("userIdentity")

        if user_identity is None:
            user_identity = {}

        request_parameters = record.get("requestParameters")

        if request_parameters is None:
            request_parameters = {}

        if not isinstance(user_identity, dict):
            raise IAMParsingError(
                "Invalid IAM user identity structure."
            )

        if not isinstance(request_parameters, dict):
            raise IAMParsingError(
                "Invalid IAM request parameters structure."
            )

        source_ip = record.get("sourceIPAddress")
        actor = user_identity.get("userName")
        target_user = request_parameters.get("userName")

        for value in (source_ip, actor, target_user):

            if value is not None and not isinstance(value, str):
                raise IAMParsingError(
                    "Invalid IAM event field type."
                )

        event = {
            "timestamp": raw_timestamp,
            "event_name": record.get("eventName"),
            "source_ip": source_ip,
            "actor": actor,
            "target_user": target_user,
        }

        iam_events.append(event)

    return iam_events


def parse_iam_events(
    log_file=IAM_LOG_FILE,
    *,
    records=None,
):
    """Parse file-based or in-memory IAM CloudTrail events."""

    if records is None:

        with open(log_file, mode="r", encoding="utf-8") as file:
            data = json.load(file)

        if not isinstance(data, dict):
            raise IAMParsingError(
                "IAM log file must contain a JSON object."
            )

        records = data.get("Records", [])

        data_source = "File-based CloudTrail logs"

    else:

        data_source = "In-memory CloudTrail records"

    iam_events = parse_iam_records(records)

    print("=" * 55)
    print("SentinelAI - AWS IAM Event Parser")
    print("=" * 55)
    print(f"Data source: {data_source}")
    print(f"Total CloudTrail records: {len(records)}")
    print(f"CreateAccessKey events: {len(iam_events)}")

    return iam_events


if __name__ == "__main__":

    events = parse_iam_events()

    print("\nNormalized IAM events:")
    print(json.dumps(events, indent=4))