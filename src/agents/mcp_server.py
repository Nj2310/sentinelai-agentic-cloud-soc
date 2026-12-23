"""
SentinelAI - Secure MCP Investigation Server

Supports legacy synthetic investigations and
tenant-scoped synthetic investigations.

Tenant authorization is established through trusted
subprocess configuration, not model-generated arguments.

Explicit execution mode is required.
Invalid or missing configuration fails closed.
"""

import os
import sys
import ipaddress

from contextlib import redirect_stdout

from mcp.server.fastmcp import FastMCP

from src.agents.investigation_tools import (
    lookup_login_activity,
)

from src.agents.tool_registry import TOOL_REGISTRY

from src.agents.tenant_context import (
    TenantContext,
    TenantAuthorizationError,
    TenantSecurityReason,
    create_tenant_context,
)

from src.agents.tenant_evidence import (
    lookup_tenant_login_activity,
)


MCP_MODE_ENV = "SENTINELAI_MCP_MODE"
MCP_TENANT_ENV = "SENTINELAI_MCP_TENANT_ID"


def resolve_execution_context(
    mode: str | None,
    tenant_id: str | None,
) -> TenantContext | None:
    """Validate trusted MCP execution configuration."""

    if mode == "legacy":

        if tenant_id not in (None, ""):
            raise TenantAuthorizationError(
                TenantSecurityReason.INVALID_TENANT_CONTEXT
            )

        return None

    if mode == "tenant":

        if tenant_id is None:
            raise TenantAuthorizationError(
                TenantSecurityReason.MISSING_TENANT_CONTEXT
            )

        return create_tenant_context(tenant_id)

    raise TenantAuthorizationError(
        TenantSecurityReason.INVALID_TENANT_CONTEXT
    )


# Importing this module does not authorize execution.
# The server remains uninitialized until explicit startup.

EXECUTION_MODE: str | None = None
EXECUTION_TENANT_CONTEXT: TenantContext | None = None


def initialize_execution_context() -> None:
    """
    Establish trusted execution scope before starting MCP.

    Missing or invalid configuration fails closed.
    No implicit legacy fallback is permitted.
    """

    global EXECUTION_MODE
    global EXECUTION_TENANT_CONTEXT

    # Clear previous scope before attempting initialization.
    EXECUTION_MODE = None
    EXECUTION_TENANT_CONTEXT = None

    mode = os.environ.get(MCP_MODE_ENV)
    tenant_id = os.environ.get(MCP_TENANT_ENV)

    context = resolve_execution_context(
        mode,
        tenant_id,
    )

    # Publish execution scope only after successful validation.
    EXECUTION_TENANT_CONTEXT = context
    EXECUTION_MODE = mode


mcp = FastMCP(
    "SentinelAI Security Investigation Server"
)


@mcp.tool()
def lookup_login_activity_mcp(
    source_ip: str,
) -> dict:
    """
    Look up login activity within the server's
    authorized evidence scope.

    Tenant identity is established through trusted
    subprocess configuration and cannot be supplied
    through model-controlled tool arguments.
    """

    tool = TOOL_REGISTRY.get(
        "lookup_login_activity"
    )

    if not tool or tool.get("read_only") is not True:

        raise ValueError(
            "Investigation tool is not authorized"
        )

    if (
        not isinstance(source_ip, str)
        or not source_ip.strip()
    ):

        raise ValueError(
            "A valid source IP address is required"
        )

    try:

        validated_ip = str(
            ipaddress.ip_address(source_ip)
        )

    except ValueError as exc:

        raise ValueError(
            "Invalid source IP address"
        ) from exc

    # Keep diagnostic parser output off the MCP
    # protocol's stdout stream.

    with redirect_stdout(sys.stderr):

        # Tenant-scoped execution.
        # Missing context must never trigger legacy fallback.

        if EXECUTION_MODE == "tenant":

            if EXECUTION_TENANT_CONTEXT is None:

                raise TenantAuthorizationError(
                    TenantSecurityReason.MISSING_TENANT_CONTEXT
                )

            return lookup_tenant_login_activity(
                validated_ip,
                tenant_context=EXECUTION_TENANT_CONTEXT,
            )

        # Explicit legacy execution.
        # Tenant context must not be present.

        if (
            EXECUTION_MODE == "legacy"
            and EXECUTION_TENANT_CONTEXT is None
        ):

            return lookup_login_activity(
                validated_ip
            )

        # Uninitialized or unexpected execution scope
        # must never permit evidence access.

        raise TenantAuthorizationError(
            TenantSecurityReason.INVALID_TENANT_CONTEXT
        )


if __name__ == "__main__":

    initialize_execution_context()

    mcp.run(transport="stdio")