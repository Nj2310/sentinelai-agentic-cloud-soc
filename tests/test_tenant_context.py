"""
SentinelAI - Trusted Tenant Context Security Tests

Validates tenant identity, immutable authorization context,
registered evidence configuration, fail-closed behavior,
and cross-tenant evidence rejection.
"""

from dataclasses import FrozenInstanceError

import pytest

from src.agents.tenant_context import (
    TENANT_DATA_ROOT,
    TENANT_REGISTRY,
    TenantContext,
    TenantAuthorizationError,
    TenantSecurityReason,
    create_tenant_context,
    require_tenant_context,
    validate_tenant_id,
    get_tenant_definition,
    authorize_tenant_scope,
    validate_tenant_evidence,
)


# ============================================================
# 1. Registered tenant identity
# ============================================================


@pytest.mark.parametrize(
    "tenant_id",
    ["tenant-a", "tenant-b"],
)
def test_registered_tenant_identity(tenant_id):

    context = create_tenant_context(tenant_id)

    assert isinstance(context, TenantContext)
    assert context.tenant_id == tenant_id
    assert validate_tenant_id(tenant_id) == tenant_id


@pytest.mark.parametrize(
    "tenant_id",
    [
        None,
        "",
        123,
        True,
        [],
        {},
        b"tenant-a",
        "a" * 65,
    ],
)
def test_invalid_tenant_identity(tenant_id):

    with pytest.raises(TenantAuthorizationError) as error:
        create_tenant_context(tenant_id)

    assert (
        error.value.reason
        == TenantSecurityReason.INVALID_TENANT_ID
    )


@pytest.mark.parametrize(
    "tenant_id",
    [
        "tenant-c",
        "TENANT-A",
        " tenant-a",
        "tenant-a ",
        "../../tenant-b",
        "*",
        "tenant-a\n",
        "tenant-a\x00",
    ],
)
def test_unknown_or_adversarial_tenant_identity(tenant_id):

    with pytest.raises(TenantAuthorizationError) as error:
        create_tenant_context(tenant_id)

    assert (
        error.value.reason
        == TenantSecurityReason.UNKNOWN_TENANT
    )


# ============================================================
# 2. Trusted context validation
# ============================================================


def test_missing_tenant_context_fails_closed():

    with pytest.raises(TenantAuthorizationError) as error:
        require_tenant_context(None)

    assert (
        error.value.reason
        == TenantSecurityReason.MISSING_TENANT_CONTEXT
    )


@pytest.mark.parametrize(
    "context",
    [
        "tenant-a",
        {"tenant_id": "tenant-a"},
        ["tenant-a"],
        123,
        True,
    ],
)
def test_untrusted_context_representation_rejected(context):

    with pytest.raises(TenantAuthorizationError) as error:
        require_tenant_context(context)

    assert (
        error.value.reason
        == TenantSecurityReason.INVALID_TENANT_CONTEXT
    )


def test_valid_context_preserves_identity():

    context = create_tenant_context("tenant-a")

    assert require_tenant_context(context) is context


def test_direct_context_construction_validates_identity():

    with pytest.raises(TenantAuthorizationError) as error:
        TenantContext(tenant_id="unauthorized-tenant")

    assert (
        error.value.reason
        == TenantSecurityReason.UNKNOWN_TENANT
    )


# ============================================================
# 3. Immutability and evidence configuration
# ============================================================


def test_tenant_context_is_immutable():

    context = create_tenant_context("tenant-a")

    with pytest.raises(FrozenInstanceError):
        context.tenant_id = "tenant-b"

    assert context.tenant_id == "tenant-a"


def test_tenant_registry_is_read_only():

    with pytest.raises(TypeError):
        TENANT_REGISTRY["tenant-c"] = None

    assert "tenant-c" not in TENANT_REGISTRY


def test_tenant_definition_is_immutable():

    context = create_tenant_context("tenant-a")
    definition = get_tenant_definition(context)

    with pytest.raises(FrozenInstanceError):
        definition.tenant_id = "tenant-b"

    assert definition.tenant_id == "tenant-a"


@pytest.mark.parametrize(
    "tenant_id",
    ["tenant-a", "tenant-b"],
)
def test_registered_evidence_paths(tenant_id):

    context = create_tenant_context(tenant_id)
    definition = get_tenant_definition(context)

    assert definition.tenant_id == tenant_id

    assert definition.login_log_path == (
        TENANT_DATA_ROOT
        / tenant_id
        / "login_events.json"
    )

    assert definition.iam_log_path == (
        TENANT_DATA_ROOT
        / tenant_id
        / "iam_events.json"
    )


def test_tenants_have_separate_evidence_paths():

    tenant_a = get_tenant_definition(
        create_tenant_context("tenant-a")
    )

    tenant_b = get_tenant_definition(
        create_tenant_context("tenant-b")
    )

    assert tenant_a.login_log_path != tenant_b.login_log_path
    assert tenant_a.iam_log_path != tenant_b.iam_log_path


# ============================================================
# 4. Tenant scope authorization
# ============================================================


@pytest.mark.parametrize(
    "tenant_id",
    ["tenant-a", "tenant-b"],
)
def test_same_tenant_scope_is_authorized(tenant_id):

    context = create_tenant_context(tenant_id)

    assert (
        authorize_tenant_scope(context, tenant_id)
        is context
    )


@pytest.mark.parametrize(
    "trusted_tenant, requested_tenant",
    [
        ("tenant-a", "tenant-b"),
        ("tenant-b", "tenant-a"),
    ],
)
def test_cross_tenant_scope_is_denied(
    trusted_tenant,
    requested_tenant,
):

    context = create_tenant_context(trusted_tenant)

    with pytest.raises(TenantAuthorizationError) as error:
        authorize_tenant_scope(
            context,
            requested_tenant,
        )

    assert (
        error.value.reason
        == TenantSecurityReason.TENANT_SCOPE_MISMATCH
    )


def test_scope_authorization_requires_context():

    with pytest.raises(TenantAuthorizationError) as error:
        authorize_tenant_scope(None, "tenant-a")

    assert (
        error.value.reason
        == TenantSecurityReason.MISSING_TENANT_CONTEXT
    )


# ============================================================
# 5. Evidence ownership validation
# ============================================================


@pytest.mark.parametrize(
    "tenant_id",
    ["tenant-a", "tenant-b"],
)
def test_same_tenant_evidence_is_accepted(tenant_id):

    context = create_tenant_context(tenant_id)

    events = [
        {
            "tenant_id": tenant_id,
            "source_ip": "198.51.100.50",
            "username": "synthetic-user",
        },
        {
            "tenant_id": tenant_id,
            "source_ip": "198.51.100.51",
            "username": "synthetic-user",
        },
    ]

    assert validate_tenant_evidence(context, events) is None


def test_empty_evidence_is_valid():

    context = create_tenant_context("tenant-a")

    assert validate_tenant_evidence(context, []) is None


@pytest.mark.parametrize(
    "trusted_tenant, evidence_tenant",
    [
        ("tenant-a", "tenant-b"),
        ("tenant-b", "tenant-a"),
    ],
)
def test_cross_tenant_evidence_is_rejected(
    trusted_tenant,
    evidence_tenant,
):

    context = create_tenant_context(trusted_tenant)

    events = [
        {
            "tenant_id": evidence_tenant,
            "source_ip": "198.51.100.50",
        }
    ]

    with pytest.raises(TenantAuthorizationError) as error:
        validate_tenant_evidence(context, events)

    assert (
        error.value.reason
        == TenantSecurityReason.TENANT_SCOPE_MISMATCH
    )


def test_mixed_tenant_evidence_with_same_ip_is_rejected():

    context = create_tenant_context("tenant-a")

    events = [
        {
            "tenant_id": "tenant-a",
            "source_ip": "198.51.100.50",
            "username": "alice",
        },
        {
            "tenant_id": "tenant-b",
            "source_ip": "198.51.100.50",
            "username": "bob",
        },
    ]

    with pytest.raises(TenantAuthorizationError) as error:
        validate_tenant_evidence(context, events)

    assert (
        error.value.reason
        == TenantSecurityReason.TENANT_SCOPE_MISMATCH
    )


@pytest.mark.parametrize(
    "events",
    [
        None,
        {},
        "invalid-evidence",
        [None],
        ["invalid-event"],
        [{"source_ip": "198.51.100.50"}],
    ],
)
def test_malformed_tenant_evidence_is_rejected(events):

    context = create_tenant_context("tenant-a")

    with pytest.raises(TenantAuthorizationError) as error:
        validate_tenant_evidence(context, events)

    assert (
        error.value.reason
        == TenantSecurityReason.INVALID_TENANT_EVIDENCE
    )


# ============================================================
# 6. Sanitized errors and fail-closed behavior
# ============================================================


def test_unknown_evidence_tenant_is_rejected():

    context = create_tenant_context("tenant-a")

    events = [{"tenant_id": "unknown-tenant"}]

    with pytest.raises(TenantAuthorizationError) as error:
        validate_tenant_evidence(context, events)

    assert (
        error.value.reason
        == TenantSecurityReason.UNKNOWN_TENANT
    )


def test_missing_context_rejects_even_empty_evidence():

    with pytest.raises(TenantAuthorizationError) as error:
        validate_tenant_evidence(None, [])

    assert (
        error.value.reason
        == TenantSecurityReason.MISSING_TENANT_CONTEXT
    )


def test_tenant_error_does_not_expose_untrusted_input():

    malicious_input = "SYNTHETIC_SECRET_MARKER_123"

    with pytest.raises(TenantAuthorizationError) as error:
        create_tenant_context(malicious_input)

    assert malicious_input not in str(error.value)

    assert str(error.value) == (
        "Tenant authorization failed: unknown_tenant"
    )