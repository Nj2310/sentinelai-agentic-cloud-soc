"""
SentinelAI - Trusted Tenant Security Context

Provides immutable tenant context and an explicit synthetic
tenant allowlist for controlled multi-tenant investigations.

Tenant identity must be established by trusted application
configuration, never by model-generated tool arguments,
alert messages, or arbitrary event metadata.
"""

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType


PROJECT_ROOT = Path(__file__).resolve().parents[2]

TENANT_DATA_ROOT = (
    PROJECT_ROOT
    / "data"
    / "cloudtrail"
    / "tenants"
)


class TenantSecurityReason(StrEnum):
    """Fixed and sanitized tenant security reason codes."""

    MISSING_TENANT_CONTEXT = "missing_tenant_context"
    INVALID_TENANT_CONTEXT = "invalid_tenant_context"
    INVALID_TENANT_ID = "invalid_tenant_id"
    UNKNOWN_TENANT = "unknown_tenant"
    TENANT_SCOPE_MISMATCH = "tenant_scope_mismatch"
    INVALID_TENANT_EVIDENCE = "invalid_tenant_evidence"


class TenantAuthorizationError(ValueError):
    """Raised when tenant authorization cannot be established."""

    def __init__(self, reason: TenantSecurityReason):

        self.reason = TenantSecurityReason(reason)

        super().__init__(
            f"Tenant authorization failed: "
            f"{self.reason.value}"
        )


@dataclass(frozen=True, slots=True)
class TenantDefinition:
    """Registered synthetic tenant evidence configuration."""

    tenant_id: str
    login_log_path: Path
    iam_log_path: Path


TENANT_REGISTRY = MappingProxyType({

    "tenant-a": TenantDefinition(
        tenant_id="tenant-a",
        login_log_path=(
            TENANT_DATA_ROOT
            / "tenant-a"
            / "login_events.json"
        ),
        iam_log_path=(
            TENANT_DATA_ROOT
            / "tenant-a"
            / "iam_events.json"
        ),
    ),

    "tenant-b": TenantDefinition(
        tenant_id="tenant-b",
        login_log_path=(
            TENANT_DATA_ROOT
            / "tenant-b"
            / "login_events.json"
        ),
        iam_log_path=(
            TENANT_DATA_ROOT
            / "tenant-b"
            / "iam_events.json"
        ),
    ),
})


def validate_tenant_id(tenant_id: str) -> str:
    """Validate an exact registered tenant identifier."""

    if (
        type(tenant_id) is not str
        or not tenant_id
        or len(tenant_id) > 64
    ):
        raise TenantAuthorizationError(
            TenantSecurityReason.INVALID_TENANT_ID
        )

    if tenant_id not in TENANT_REGISTRY:
        raise TenantAuthorizationError(
            TenantSecurityReason.UNKNOWN_TENANT
        )

    return tenant_id


@dataclass(frozen=True, slots=True)
class TenantContext:
    """
    Immutable application-provided tenant scope.

    This object represents an established tenant scope.
    It does not authenticate a user or independently
    prove that a caller is entitled to that tenant.

    Only trusted application code may establish it.
    """

    tenant_id: str

    def __post_init__(self):

        validate_tenant_id(self.tenant_id)


def create_tenant_context(
    tenant_id: str,
) -> TenantContext:
    """Create context from trusted application configuration."""

    return TenantContext(
        tenant_id=validate_tenant_id(tenant_id)
    )


def require_tenant_context(
    context: TenantContext | None,
) -> TenantContext:
    """Require a valid tenant context without fallback."""

    if context is None:
        raise TenantAuthorizationError(
            TenantSecurityReason.MISSING_TENANT_CONTEXT
        )

    if type(context) is not TenantContext:
        raise TenantAuthorizationError(
            TenantSecurityReason.INVALID_TENANT_CONTEXT
        )

    validate_tenant_id(context.tenant_id)

    return context


def get_tenant_definition(
    context: TenantContext,
) -> TenantDefinition:
    """Resolve evidence configuration from the trusted registry."""

    context = require_tenant_context(context)

    return TENANT_REGISTRY[context.tenant_id]


def authorize_tenant_scope(
    context: TenantContext,
    requested_tenant_id: str,
) -> TenantContext:
    """Reject requests outside the established tenant scope."""

    context = require_tenant_context(context)

    requested_tenant_id = validate_tenant_id(
        requested_tenant_id
    )

    if requested_tenant_id != context.tenant_id:
        raise TenantAuthorizationError(
            TenantSecurityReason.TENANT_SCOPE_MISMATCH
        )

    return context


def validate_tenant_evidence(
    context: TenantContext,
    events: list,
) -> None:
    """
    Validate tenant ownership labels on normalized evidence.

    Ownership labels must have been assigned by trusted
    ingestion code using the registered evidence source.
    Labels alone do not prove evidence provenance.
    """

    context = require_tenant_context(context)

    if not isinstance(events, list):
        raise TenantAuthorizationError(
            TenantSecurityReason.INVALID_TENANT_EVIDENCE
        )

    for event in events:

        if not isinstance(event, dict):
            raise TenantAuthorizationError(
                TenantSecurityReason.INVALID_TENANT_EVIDENCE
            )

        if "tenant_id" not in event:
            raise TenantAuthorizationError(
                TenantSecurityReason.INVALID_TENANT_EVIDENCE
            )

        authorize_tenant_scope(
            context,
            event["tenant_id"],
        )