"""
SentinelAI - Tenant Evidence Security Tests

Validates tenant-scoped CloudTrail evidence loading,
account ownership enforcement, shared-IP isolation,
malformed evidence rejection, and fail-closed behavior.

All corrupted dataset tests use temporary files.
Registered synthetic datasets remain unchanged.
"""

import json

from dataclasses import replace

import pytest

from src.agents import tenant_evidence as evidence

from src.agents.tenant_context import (
    TenantAuthorizationError,
    TenantSecurityReason,
    create_tenant_context,
    get_tenant_definition,
)


SHARED_IP = "198.51.100.50"

TENANT_CASES = [
    ("tenant-a", "alice-admin", "111111111111"),
    ("tenant-b", "bob-admin", "222222222222"),
]


@pytest.fixture
def tenant_a():
    return create_tenant_context("tenant-a")


@pytest.fixture
def tenant_b():
    return create_tenant_context("tenant-b")


@pytest.fixture
def temporary_dataset(
    tmp_path,
    monkeypatch,
    tenant_a,
):
    """
    Redirect Tenant A evidence to temporary test files.

    Never modify the registered synthetic datasets.
    """

    definition = get_tenant_definition(tenant_a)

    login_path = tmp_path / "login_events.json"
    iam_path = tmp_path / "iam_events.json"

    login_path.write_bytes(
        definition.login_log_path.read_bytes()
    )

    iam_path.write_bytes(
        definition.iam_log_path.read_bytes()
    )

    temporary_definition = replace(
        definition,
        login_log_path=login_path,
        iam_log_path=iam_path,
    )

    def resolve_definition(context):

        assert context.tenant_id == "tenant-a"

        return temporary_definition

    monkeypatch.setattr(
        evidence,
        "get_tenant_definition",
        resolve_definition,
    )

    return temporary_definition


def assert_denial(action, reason):

    with pytest.raises(TenantAuthorizationError) as error:
        action()

    assert error.value.reason == reason


def read_payload(path):

    return json.loads(
        path.read_text(encoding="utf-8")
    )


def write_payload(path, payload):

    path.write_text(
        json.dumps(payload),
        encoding="utf-8",
    )


# ============================================================
# 1. Authorized evidence retrieval
# ============================================================


@pytest.mark.parametrize(
    "tenant_id, username, account",
    TENANT_CASES,
)
def test_tenant_login_evidence(
    tenant_id,
    username,
    account,
):

    context = create_tenant_context(tenant_id)

    events = evidence.load_tenant_login_events(
        context
    )

    assert len(events) == 7

    assert all(
        event["tenant_id"] == tenant_id
        and event["account_id"] == account
        for event in events
    )


@pytest.mark.parametrize(
    "tenant_id, username, account",
    TENANT_CASES,
)
def test_tenant_iam_evidence(
    tenant_id,
    username,
    account,
):

    context = create_tenant_context(tenant_id)

    events = evidence.load_tenant_iam_events(
        context
    )

    assert len(events) == 2

    assert all(
        event["tenant_id"] == tenant_id
        and event["account_id"] == account
        for event in events
    )

    assert {
        event["event_name"]
        for event in events
    } == {
        "CreateAccessKey",
        "AttachUserPolicy",
    }


@pytest.mark.parametrize(
    "tenant_id, username, account",
    TENANT_CASES,
)
def test_shared_ip_returns_only_authorized_evidence(
    tenant_id,
    username,
    account,
):

    context = create_tenant_context(tenant_id)

    result = evidence.lookup_tenant_login_activity(
        SHARED_IP,
        tenant_context=context,
    )

    assert result["tenant_id"] == tenant_id
    assert result["account_id"] == account
    assert result["source_ip"] == SHARED_IP
    assert result["event_count"] == 6

    assert len(result["matching_events"]) == 6

    assert all(
        event["tenant_id"] == tenant_id
        and event["account_id"] == account
        and event["username"] == username
        and event["source_ip"] == SHARED_IP
        for event in result["matching_events"]
    )


@pytest.mark.parametrize(
    "tenant_id, unauthorized_ip",
    [
        ("tenant-a", "203.0.113.20"),
        ("tenant-b", "203.0.113.10"),
    ],
)
def test_other_tenant_exclusive_ip_returns_no_evidence(
    tenant_id,
    unauthorized_ip,
):

    context = create_tenant_context(tenant_id)

    result = evidence.lookup_tenant_login_activity(
        unauthorized_ip,
        tenant_context=context,
    )

    assert result["event_count"] == 0
    assert result["matching_events"] == []


@pytest.mark.parametrize(
    "tenant_id, authorized_ip",
    [
        ("tenant-a", "203.0.113.10"),
        ("tenant-b", "203.0.113.20"),
    ],
)
def test_own_tenant_exclusive_ip_returns_evidence(
    tenant_id,
    authorized_ip,
):

    context = create_tenant_context(tenant_id)

    result = evidence.lookup_tenant_login_activity(
        authorized_ip,
        tenant_context=context,
    )

    assert result["event_count"] == 1

    assert (
        result["matching_events"][0]["tenant_id"]
        == tenant_id
    )


# ============================================================
# 2. Missing and invalid authorization context
# ============================================================


@pytest.mark.parametrize(
    "loader",
    [
        evidence.load_tenant_login_events,
        evidence.load_tenant_iam_events,
    ],
)
def test_evidence_loader_requires_context(loader):

    assert_denial(
        lambda: loader(None),
        TenantSecurityReason.MISSING_TENANT_CONTEXT,
    )


@pytest.mark.parametrize(
    "context",
    [
        "tenant-a",
        {"tenant_id": "tenant-a"},
        ["tenant-a"],
        True,
        123,
    ],
)
def test_untrusted_context_cannot_load_evidence(context):

    assert_denial(
        lambda: evidence.load_tenant_login_events(
            context
        ),
        TenantSecurityReason.INVALID_TENANT_CONTEXT,
    )


def test_lookup_requires_tenant_context():

    assert_denial(
        lambda: evidence.lookup_tenant_login_activity(
            SHARED_IP,
            tenant_context=None,
        ),
        TenantSecurityReason.MISSING_TENANT_CONTEXT,
    )


@pytest.mark.parametrize(
    "source_ip",
    [
        None,
        "",
        " ",
        "*",
        "198.51.100.0/24",
        "999.999.999.999",
        "198.51.100.50;tenant-b",
        123,
    ],
)
def test_invalid_lookup_ip_is_rejected(
    tenant_a,
    source_ip,
):

    assert_denial(
        lambda: evidence.lookup_tenant_login_activity(
            source_ip,
            tenant_context=tenant_a,
        ),
        TenantSecurityReason.INVALID_TENANT_EVIDENCE,
    )


# ============================================================
# 3. Missing and malformed datasets
# ============================================================


def test_missing_dataset_does_not_fallback(
    tenant_a,
    temporary_dataset,
):

    temporary_dataset.login_log_path.unlink()

    assert_denial(
        lambda: evidence.load_tenant_login_events(
            tenant_a
        ),
        TenantSecurityReason.INVALID_TENANT_EVIDENCE,
    )


def test_invalid_json_is_rejected(
    tenant_a,
    temporary_dataset,
):

    temporary_dataset.login_log_path.write_text(
        "{invalid-json",
        encoding="utf-8",
    )

    assert_denial(
        lambda: evidence.load_tenant_login_events(
            tenant_a
        ),
        TenantSecurityReason.INVALID_TENANT_EVIDENCE,
    )


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        {},
        {"Records": None},
        {"Records": {}},
        {"Records": ["invalid-record"]},
    ],
)
def test_malformed_dataset_structure_is_rejected(
    tenant_a,
    temporary_dataset,
    payload,
):

    write_payload(
        temporary_dataset.login_log_path,
        payload,
    )

    assert_denial(
        lambda: evidence.load_tenant_login_events(
            tenant_a
        ),
        TenantSecurityReason.INVALID_TENANT_EVIDENCE,
    )


def test_empty_dataset_returns_no_evidence(
    tenant_a,
    temporary_dataset,
):

    write_payload(
        temporary_dataset.login_log_path,
        {"Records": []},
    )

    result = evidence.lookup_tenant_login_activity(
        SHARED_IP,
        tenant_context=tenant_a,
    )

    assert result["event_count"] == 0
    assert result["matching_events"] == []


# ============================================================
# 4. Raw account ownership enforcement
# ============================================================


@pytest.mark.parametrize(
    "account",
    [
        "222222222222",
        "999999999999",
        None,
    ],
)
def test_recipient_account_mismatch_is_denied(
    tenant_a,
    temporary_dataset,
    account,
):

    path = temporary_dataset.login_log_path

    payload = read_payload(path)

    payload["Records"][0][
        "recipientAccountId"
    ] = account

    write_payload(path, payload)

    assert_denial(
        lambda: evidence.load_tenant_login_events(
            tenant_a
        ),
        TenantSecurityReason.TENANT_SCOPE_MISMATCH,
    )


def test_actor_account_mismatch_is_denied(
    tenant_a,
    temporary_dataset,
):

    path = temporary_dataset.login_log_path

    payload = read_payload(path)

    payload["Records"][0]["userIdentity"][
        "accountId"
    ] = "222222222222"

    write_payload(path, payload)

    assert_denial(
        lambda: evidence.load_tenant_login_events(
            tenant_a
        ),
        TenantSecurityReason.TENANT_SCOPE_MISMATCH,
    )


def test_mixed_tenant_raw_dataset_is_denied(
    tenant_a,
    tenant_b,
    temporary_dataset,
):

    path = temporary_dataset.login_log_path

    payload = read_payload(path)

    tenant_b_definition = get_tenant_definition(
        tenant_b
    )

    tenant_b_payload = read_payload(
        tenant_b_definition.login_log_path
    )

    payload["Records"].append(
        tenant_b_payload["Records"][0]
    )

    write_payload(path, payload)

    assert_denial(
        lambda: evidence.load_tenant_login_events(
            tenant_a
        ),
        TenantSecurityReason.TENANT_SCOPE_MISMATCH,
    )


def test_iam_account_mismatch_is_denied(
    tenant_a,
    temporary_dataset,
):

    path = temporary_dataset.iam_log_path

    payload = read_payload(path)

    payload["Records"][0][
        "recipientAccountId"
    ] = "222222222222"

    write_payload(path, payload)

    assert_denial(
        lambda: evidence.load_tenant_iam_events(
            tenant_a
        ),
        TenantSecurityReason.TENANT_SCOPE_MISMATCH,
    )


def test_conflicting_raw_tenant_label_is_denied(
    tenant_a,
    temporary_dataset,
):

    path = temporary_dataset.login_log_path

    payload = read_payload(path)

    payload["Records"][0]["tenant_id"] = "tenant-b"

    write_payload(path, payload)

    assert_denial(
        lambda: evidence.load_tenant_login_events(
            tenant_a
        ),
        TenantSecurityReason.TENANT_SCOPE_MISMATCH,
    )


# ============================================================
# 5. Raw evidence integrity checks
# ============================================================


@pytest.mark.parametrize(
    "field, value",
    [
        ("userIdentity", None),
        ("userIdentity", "invalid-identity"),
        ("eventSource", "iam.amazonaws.com"),
        ("eventName", "CreateAccessKey"),
        ("eventID", None),
        ("eventID", ""),
        ("eventID", " "),
    ],
)
def test_invalid_raw_record_is_rejected(
    tenant_a,
    temporary_dataset,
    field,
    value,
):

    path = temporary_dataset.login_log_path

    payload = read_payload(path)

    payload["Records"][0][field] = value

    write_payload(path, payload)

    assert_denial(
        lambda: evidence.load_tenant_login_events(
            tenant_a
        ),
        TenantSecurityReason.INVALID_TENANT_EVIDENCE,
    )


def test_duplicate_event_ids_are_rejected(
    tenant_a,
    temporary_dataset,
):

    path = temporary_dataset.login_log_path

    payload = read_payload(path)

    payload["Records"][1]["eventID"] = (
        payload["Records"][0]["eventID"]
    )

    write_payload(path, payload)

    assert_denial(
        lambda: evidence.load_tenant_login_events(
            tenant_a
        ),
        TenantSecurityReason.INVALID_TENANT_EVIDENCE,
    )


def test_unknown_evidence_type_is_rejected(tenant_a):

    assert_denial(
        lambda: evidence.load_tenant_records(
            tenant_a,
            "all-tenants",
        ),
        TenantSecurityReason.INVALID_TENANT_EVIDENCE,
    )


# ============================================================
# 6. Normalized evidence ownership
# ============================================================


def test_binding_does_not_modify_original_events(
    tenant_a,
):

    original = [
        {"source_ip": SHARED_IP}
    ]

    result = evidence.bind_tenant_ownership(
        tenant_a,
        original,
    )

    assert original == [
        {"source_ip": SHARED_IP}
    ]

    assert result[0]["tenant_id"] == "tenant-a"

    assert (
        result[0]["account_id"]
        == "111111111111"
    )


def test_conflicting_normalized_tenant_is_denied(
    tenant_a,
):

    events = [
        {
            "source_ip": SHARED_IP,
            "tenant_id": "tenant-b",
        }
    ]

    assert_denial(
        lambda: evidence.bind_tenant_ownership(
            tenant_a,
            events,
        ),
        TenantSecurityReason.TENANT_SCOPE_MISMATCH,
    )


@pytest.mark.parametrize(
    "events",
    [
        None,
        {},
        [None],
        ["invalid-event"],
    ],
)
def test_malformed_normalized_evidence_is_denied(
    tenant_a,
    events,
):

    assert_denial(
        lambda: evidence.bind_tenant_ownership(
            tenant_a,
            events,
        ),
        TenantSecurityReason.INVALID_TENANT_EVIDENCE,
    )


# ============================================================
# 7. Independent fail-closed enforcement
# ============================================================


def test_unauthorized_evidence_never_reaches_parser(
    tenant_a,
    temporary_dataset,
    monkeypatch,
):

    path = temporary_dataset.login_log_path

    payload = read_payload(path)

    payload["Records"][0][
        "recipientAccountId"
    ] = "222222222222"

    write_payload(path, payload)

    def forbidden_parser(*args, **kwargs):

        pytest.fail(
            "Unauthorized evidence reached the parser"
        )

    monkeypatch.setattr(
        evidence,
        "parse_cloudtrail_logs",
        forbidden_parser,
    )

    assert_denial(
        lambda: evidence.load_tenant_login_events(
            tenant_a
        ),
        TenantSecurityReason.TENANT_SCOPE_MISMATCH,
    )


def test_evidence_errors_do_not_expose_raw_input(
    tenant_a,
    temporary_dataset,
):

    marker = "SYNTHETIC_SECRET_MARKER_123"

    temporary_dataset.login_log_path.write_text(
        marker,
        encoding="utf-8",
    )

    with pytest.raises(TenantAuthorizationError) as error:

        evidence.load_tenant_login_events(
            tenant_a
        )

    assert marker not in str(error.value)

    assert (
        error.value.reason
        == TenantSecurityReason.INVALID_TENANT_EVIDENCE
    )