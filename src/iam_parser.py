"""
SentinelAI - Advanced AWS IAM Event Parser

Supports synthetic file-based CloudTrail logs and
in-memory IAM records retrieved through AWS CloudTrail ingestion.

Normalizes security-relevant IAM operations without retaining
raw policy documents, credentials, or complete response payloads.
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


SUPPORTED_IAM_EVENTS = frozenset({
    "CreateAccessKey",
    "AttachUserPolicy",
    "AttachRolePolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "UpdateAssumeRolePolicy",
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
    "AddUserToGroup",
})


class IAMParsingError(ValueError):
    """Raised when IAM records cannot be safely parsed."""


def optional_mapping(value, field_name):
    """Validate an optional CloudTrail object."""

    if value is None:
        return {}

    if not isinstance(value, dict):
        raise IAMParsingError(
            f"Invalid IAM {field_name} structure."
        )

    return value


def optional_string(value, field_name):
    """Validate an optional string field."""

    if value is None:
        return None

    if not isinstance(value, str):
        raise IAMParsingError(
            f"Invalid IAM {field_name} field type."
        )

    return value if value.strip() else None


def optional_boolean(value, field_name):
    """Validate an optional Boolean field."""

    if value is None:
        return None

    if type(value) is not bool:
        raise IAMParsingError(
            f"Invalid IAM {field_name} flag."
        )

    return value


def validate_timestamp(raw_timestamp):
    """Validate a timezone-aware CloudTrail timestamp."""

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

    return raw_timestamp


def extract_actor(user_identity):
    """Extract identity information without assuming identity type."""

    actor_type = optional_string(
        user_identity.get("type"),
        "actor type",
    )

    actor_arn = optional_string(
        user_identity.get("arn"),
        "actor ARN",
    )

    username = optional_string(
        user_identity.get("userName"),
        "actor username",
    )

    principal_id = optional_string(
        user_identity.get("principalId"),
        "principal ID",
    )

    if actor_type == "IAMUser":
        actor = username or actor_arn or principal_id

    elif actor_type == "Root":
        actor = actor_arn or principal_id or "Root"

    elif actor_type in {
        "AssumedRole",
        "FederatedUser",
    }:
        actor = actor_arn or principal_id

    elif actor_type == "AWSService":
        actor = optional_string(
            user_identity.get("invokedBy"),
            "invoking service",
        ) or actor_arn or principal_id

    else:
        actor = actor_arn or username or principal_id

    return actor, actor_type, actor_arn


def determine_outcome(record):
    """Classify operation outcome using CloudTrail evidence."""

    error_code = optional_string(
        record.get("errorCode"),
        "error code",
    )

    error_message = optional_string(
        record.get("errorMessage"),
        "error message",
    )

    if error_code or error_message:
        return "failure", error_code

    if "responseElements" in record:

        response = record["responseElements"]

        if response is not None and not isinstance(
            response, dict
        ):
            raise IAMParsingError(
                "Invalid IAM response elements structure."
            )

        # Successful IAM operations may have null responses.
        # No recorded error is treated as apparent success.
        return "success", None

    # Conservative classification for missing response evidence.
    # Missing response elements alone do not prove failure.
    return "unknown", None


def extract_policy_version(
    event_name,
    request_parameters,
    response_elements,
    outcome,
):
    """Extract minimal policy-version and activation evidence."""

    policy_version = optional_string(
        request_parameters.get("versionId"),
        "policy version",
    )

    set_as_default = optional_boolean(
        request_parameters.get("setAsDefault"),
        "default policy version",
    )

    if event_name != "CreatePolicyVersion":
        return policy_version, set_as_default

    # CreatePolicyVersion returns the newly created version
    # in responseElements.policyVersion.
    policy_version = None

    response_version = optional_mapping(
        response_elements.get("policyVersion"),
        "policy version response",
    )

    created_version = optional_string(
        response_version.get("versionId"),
        "created policy version",
    )

    response_default = optional_boolean(
        response_version.get("isDefaultVersion"),
        "response default policy version",
    )

    if outcome == "success":

        policy_version = created_version

        # Prefer recorded response evidence over request intent
        # when the response explicitly reports activation status.
        if response_default is not None:
            set_as_default = response_default

    # Failed or uncertain operations must not be treated as
    # evidence that a new policy version was created.

    return policy_version, set_as_default


def parse_iam_records(records):
    """Extract normalized security-relevant IAM events."""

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

        if record.get("eventSource") != "iam.amazonaws.com":
            continue

        event_name = record.get("eventName")

        if not isinstance(event_name, str):
            raise IAMParsingError(
                "Invalid IAM event name."
            )

        if event_name not in SUPPORTED_IAM_EVENTS:
            continue

        timestamp = validate_timestamp(
            record.get("eventTime")
        )

        user_identity = optional_mapping(
            record.get("userIdentity"),
            "user identity",
        )

        request_parameters = optional_mapping(
            record.get("requestParameters"),
            "request parameters",
        )

        response_elements = optional_mapping(
            record.get("responseElements"),
            "response elements",
        )

        actor, actor_type, actor_arn = extract_actor(
            user_identity
        )

        source_ip = optional_string(
            record.get("sourceIPAddress"),
            "source IP",
        )

        target_user = optional_string(
            request_parameters.get("userName"),
            "target user",
        )

        target_role = optional_string(
            request_parameters.get("roleName"),
            "target role",
        )

        target_group = optional_string(
            request_parameters.get("groupName"),
            "target group",
        )

        policy_arn = optional_string(
            request_parameters.get("policyArn"),
            "policy ARN",
        )

        policy_name = optional_string(
            request_parameters.get("policyName"),
            "policy name",
        )

        outcome, error_code = determine_outcome(record)

        policy_version, set_as_default = (
            extract_policy_version(
                event_name,
                request_parameters,
                response_elements,
                outcome,
            )
        )

        if event_name == "CreateAccessKey":

            access_key = optional_mapping(
                response_elements.get("accessKey"),
                "access key response",
            )

            response_username = optional_string(
                access_key.get("userName"),
                "access key username",
            )

            if target_user is None:
                target_user = response_username

            # IAM users may omit userName when creating
            # an access key for their own identity.
            if (
                target_user is None
                and actor_type == "IAMUser"
            ):
                target_user = optional_string(
                    user_identity.get("userName"),
                    "actor username",
                )

        event = {
            "timestamp": timestamp,
            "event_name": event_name,
            "source_ip": source_ip,
            "actor": actor,
            "actor_type": actor_type,
            "actor_arn": actor_arn,
            "target_user": target_user,
            "target_role": target_role,
            "target_group": target_group,
            "policy_arn": policy_arn,
            "policy_name": policy_name,
            "policy_version": policy_version,
            "set_as_default": set_as_default,
            "outcome": outcome,
            "error_code": error_code,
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
    print("SentinelAI - Advanced AWS IAM Event Parser")
    print("=" * 55)
    print(f"Data source: {data_source}")
    print(f"Total CloudTrail records: {len(records)}")
    print(f"Security-relevant IAM events: {len(iam_events)}")

    for outcome in ("success", "failure", "unknown"):

        count = sum(
            event["outcome"] == outcome
            for event in iam_events
        )

        print(f"{outcome.capitalize()} operations: {count}")

    return iam_events


if __name__ == "__main__":

    events = parse_iam_events()

    print("\nNormalized IAM events:")
    print(json.dumps(events, indent=4))