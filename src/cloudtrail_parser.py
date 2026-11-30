"""
SentinelAI - AWS CloudTrail Log Parser

Supports synthetic file-based CloudTrail logs and
in-memory records retrieved through AWS CloudTrail ingestion.
"""

from datetime import datetime, timezone
import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

CLOUDTRAIL_FILE = (
    PROJECT_ROOT / "data" / "cloudtrail" / "cloudtrail_login_events.json"
)


class CloudTrailParsingError(ValueError):
    """Raised when CloudTrail records cannot be safely parsed."""


def parse_cloudtrail_records(records):
    """Extract normalized console login events from CloudTrail records."""

    if not isinstance(records, list):
        raise CloudTrailParsingError(
            "CloudTrail records must be a list."
        )

    login_events = []

    for record in records:

        if not isinstance(record, dict):
            raise CloudTrailParsingError(
                "Invalid CloudTrail record structure."
            )

        if (
            record.get("eventSource") != "signin.amazonaws.com"
            or record.get("eventName") != "ConsoleLogin"
        ):
            continue

        raw_timestamp = record.get("eventTime")

        if not isinstance(raw_timestamp, str):
            raise CloudTrailParsingError(
                "Console login event is missing a valid timestamp."
            )

        try:
            event_time = datetime.fromisoformat(
                raw_timestamp.replace("Z", "+00:00")
            )

            if event_time.tzinfo is None:
                raise ValueError("Missing timezone")

            timestamp = event_time.astimezone(
                timezone.utc
            ).strftime("%Y-%m-%d %H:%M:%S")

        except (ValueError, OverflowError):
            raise CloudTrailParsingError(
                "Console login event contains an invalid timestamp."
            ) from None

        user_identity = record.get("userIdentity")

        if user_identity is None:
            user_identity = {}

        response_elements = record.get("responseElements")

        if response_elements is None:
            response_elements = {}

        if not isinstance(user_identity, dict):
            raise CloudTrailParsingError(
                "Invalid CloudTrail user identity structure."
            )

        if not isinstance(response_elements, dict):
            raise CloudTrailParsingError(
                "Invalid CloudTrail response elements structure."
            )

        source_ip = record.get("sourceIPAddress")
        username = user_identity.get("userName")
        status = response_elements.get("ConsoleLogin")

        for value in (source_ip, username, status):
            if value is not None and not isinstance(value, str):
                raise CloudTrailParsingError(
                    "Invalid console login event field type."
                )

        login_event = {
            "timestamp": timestamp,
            "source_ip": source_ip,
            "username": username,
            "status": status,
        }

        login_events.append(login_event)

    return login_events


def parse_cloudtrail_logs(
    log_file=CLOUDTRAIL_FILE,
    *,
    records=None,
):
    """Parse file-based or in-memory CloudTrail records."""

    if records is None:

        with open(log_file, mode="r", encoding="utf-8") as file:
            data = json.load(file)

        if not isinstance(data, dict):
            raise CloudTrailParsingError(
                "CloudTrail log file must contain a JSON object."
            )

        records = data.get("Records", [])

        data_source = "File-based CloudTrail logs"

    else:

        data_source = "In-memory CloudTrail records"

    login_events = parse_cloudtrail_records(records)

    print("=" * 55)
    print("SentinelAI - AWS CloudTrail Log Parser")
    print("=" * 55)
    print(f"Data source: {data_source}")
    print(f"Total CloudTrail records: {len(records)}")
    print(f"Console login events: {len(login_events)}")

    return login_events


if __name__ == "__main__":

    from detector import detect_brute_force

    events = parse_cloudtrail_logs()

    print("\nRunning SentinelAI detection on CloudTrail events...\n")

    detected_ips = detect_brute_force(
        events=events,
        save_alerts=False,
    )

    print("\nCloudTrail detection results:")
    print(f"Suspicious IP addresses: {detected_ips}")