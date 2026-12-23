"""Trusted application execution scope for synthetic investigations."""

import os
from pathlib import Path

from src.agents.mcp_client import validate_execution_scope
from src.agents.tenant_context import (
    TenantContext,
    TenantAuthorizationError,
    TenantSecurityReason,
)
from src.agents.tenant_evidence import TENANT_ACCOUNT_REGISTRY


def scope_metadata(context: TenantContext) -> dict:
    """Return ownership labels from the validated application context."""
    context = validate_execution_scope("tenant", context)
    return {
        "tenant_id": context.tenant_id,
        "account_id": TENANT_ACCOUNT_REGISTRY[context.tenant_id],
    }


def validate_investigation_scope(
    execution_mode: str,
    tenant_context: TenantContext | None,
    alert: dict | None = None,
) -> TenantContext | None:
    """Check scope and reject conflicting alert labels; never derive scope from them."""
    context = validate_execution_scope(execution_mode, tenant_context)
    if isinstance(alert, dict):
        if context is None:
            if "tenant_id" in alert or "account_id" in alert:
                raise TenantAuthorizationError(
                    TenantSecurityReason.INVALID_TENANT_CONTEXT
                )
        else:
            for key, expected in scope_metadata(context).items():
                if key in alert and alert[key] != expected:
                    raise TenantAuthorizationError(
                        TenantSecurityReason.TENANT_SCOPE_MISMATCH
                    )
    return context


def load_application_scope() -> tuple[str, TenantContext | None]:
    """Read trusted local operator configuration, not alert or model data."""
    from src.agents.tenant_context import create_tenant_context

    mode = os.environ.get("SENTINELAI_EXECUTION_MODE", "legacy")
    tenant_id = os.environ.get("SENTINELAI_TENANT_ID")
    if mode == "tenant":
        if tenant_id is None:
            raise TenantAuthorizationError(
                TenantSecurityReason.MISSING_TENANT_CONTEXT
            )
        context = create_tenant_context(tenant_id)
    else:
        if tenant_id is not None:
            raise TenantAuthorizationError(
                TenantSecurityReason.INVALID_TENANT_CONTEXT
            )
        context = None
    return mode, validate_execution_scope(mode, context)


def tenant_artifact_path(base_path, context: TenantContext) -> Path:
    """Derive distinct tenant artifact paths from trusted base paths."""
    context = validate_investigation_scope("tenant", context)
    base = Path(base_path)
    return base.parent / "tenants" / context.tenant_id / base.name
