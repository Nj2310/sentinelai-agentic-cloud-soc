"""
SentinelAI - Tenant-Scoped Evidence Loading

Loads synthetic CloudTrail evidence exclusively from
registered tenant datasets.

Tenant ownership is validated before normalization.
No fallback to another tenant or the legacy dataset
is permitted.
"""

import json
import ipaddress

from types import MappingProxyType

from src.cloudtrail_parser import parse_cloudtrail_logs
from src.iam_parser import parse_iam_events

from src.agents.tenant_context import (
    TenantContext,
    TenantAuthorizationError,
    TenantSecurityReason,
    require_tenant_context,
    get_tenant_definition,
    validate_tenant_evidence,
)


TENANT_ACCOUNT_REGISTRY = MappingProxyType({
    "tenant-a": "111111111111",
    "tenant-b": "222222222222",
})


def reject_invalid_evidence():
    """Reject invalid evidence without exposing raw data."""

    raise TenantAuthorizationError(
        TenantSecurityReason.INVALID_TENANT_EVIDENCE
    )


def load_tenant_records(
    context: TenantContext,
    evidence_type: str,
) -> list:
    """Load and validate registered raw CloudTrail records."""

    context = require_tenant_context(context)

    definition = get_tenant_definition(context)

    expected_account = TENANT_ACCOUNT_REGISTRY[
        context.tenant_id
    ]

    if evidence_type == "login":

        path = definition.login_log_path
        expected_source = "signin.amazonaws.com"

    elif evidence_type == "iam":

        path = definition.iam_log_path
        expected_source = "iam.amazonaws.com"

    else:
        reject_invalid_evidence()

    try:

        payload = json.loads(
            path.read_text(encoding="utf-8")
        )

    except (OSError, ValueError):

        raise TenantAuthorizationError(
            TenantSecurityReason.INVALID_TENANT_EVIDENCE
        ) from None

    if not isinstance(payload, dict):
        reject_invalid_evidence()

    records = payload.get("Records")

    if not isinstance(records, list):
        reject_invalid_evidence()

    event_ids = set()

    for record in records:

        if not isinstance(record, dict):
            reject_invalid_evidence()

        if (
            record.get("recipientAccountId")
            != expected_account
        ):
            raise TenantAuthorizationError(
                TenantSecurityReason.TENANT_SCOPE_MISMATCH
            )

        identity = record.get("userIdentity")

        if not isinstance(identity, dict):
            reject_invalid_evidence()

        if identity.get("accountId") != expected_account:

            raise TenantAuthorizationError(
                TenantSecurityReason.TENANT_SCOPE_MISMATCH
            )

        if record.get("eventSource") != expected_source:
            reject_invalid_evidence()

        if (
            evidence_type == "login"
            and record.get("eventName") != "ConsoleLogin"
        ):
            reject_invalid_evidence()

        event_id = record.get("eventID")

        if (
            not isinstance(event_id, str)
            or not event_id.strip()
            or event_id in event_ids
        ):
            reject_invalid_evidence()

        event_ids.add(event_id)

        # Reject conflicting tenant metadata if present.
        if (
            "tenant_id" in record
            and record["tenant_id"] != context.tenant_id
        ):
            raise TenantAuthorizationError(
                TenantSecurityReason.TENANT_SCOPE_MISMATCH
            )

    return records


def bind_tenant_ownership(
    context: TenantContext,
    events: list,
) -> list:
    """Attach trusted tenant metadata to normalized evidence."""

    context = require_tenant_context(context)

    if not isinstance(events, list):
        reject_invalid_evidence()

    scoped_events = []

    for event in events:

        if not isinstance(event, dict):
            reject_invalid_evidence()

        if (
            "tenant_id" in event
            and event["tenant_id"] != context.tenant_id
        ):
            raise TenantAuthorizationError(
                TenantSecurityReason.TENANT_SCOPE_MISMATCH
            )

        scoped_event = {
            **event,
            "tenant_id": context.tenant_id,
            "account_id": TENANT_ACCOUNT_REGISTRY[
                context.tenant_id
            ],
        }

        scoped_events.append(scoped_event)

    validate_tenant_evidence(
        context,
        scoped_events,
    )

    return scoped_events


def load_tenant_login_events(
    context: TenantContext,
) -> list:
    """Load normalized login evidence for one tenant."""

    context = require_tenant_context(context)

    records = load_tenant_records(
        context,
        "login",
    )

    events = parse_cloudtrail_logs(
        records=records,
    )

    return bind_tenant_ownership(
        context,
        events,
    )


def load_tenant_iam_events(
    context: TenantContext,
) -> list:
    """Load normalized IAM evidence for one tenant."""

    context = require_tenant_context(context)

    records = load_tenant_records(
        context,
        "iam",
    )

    events = parse_iam_events(
        records=records,
    )

    return bind_tenant_ownership(
        context,
        events,
    )


def lookup_tenant_login_activity(
    source_ip: str,
    *,
    tenant_context: TenantContext,
) -> dict:
    """Retrieve login evidence within authorized tenant scope."""

    context = require_tenant_context(
        tenant_context
    )

    if (
        not isinstance(source_ip, str)
        or not source_ip.strip()
    ):
        reject_invalid_evidence()

    try:

        validated_ip = str(
            ipaddress.ip_address(source_ip)
        )

    except ValueError:

        raise TenantAuthorizationError(
            TenantSecurityReason.INVALID_TENANT_EVIDENCE
        ) from None

    events = load_tenant_login_events(context)

    matching_events = [
        event
        for event in events
        if event.get("source_ip") == validated_ip
    ]

    validate_tenant_evidence(
        context,
        matching_events,
    )

    return {
        "tenant_id": context.tenant_id,
        "account_id": TENANT_ACCOUNT_REGISTRY[
            context.tenant_id
        ],
        "source_ip": validated_ip,
        "matching_events": matching_events,
        "event_count": len(matching_events),
    }