"""
SentinelAI - Secure MCP Investigation Client

Supports legacy and tenant-scoped synthetic investigations.

Tenant context is supplied by trusted application code,
never by model-generated tool arguments.

MCP responses are independently validated before evidence
is returned to the investigation workflow.
"""

import asyncio
import ipaddress
import json
import sys

from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from src.agents.tenant_context import (
    TenantContext,
    TenantAuthorizationError,
    TenantSecurityReason,
    require_tenant_context,
    validate_tenant_evidence,
)

from src.agents.tenant_evidence import (
    TENANT_ACCOUNT_REGISTRY,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]

MCP_TIMEOUT_SECONDS = 30

MCP_MODE_ENV = "SENTINELAI_MCP_MODE"
MCP_TENANT_ENV = "SENTINELAI_MCP_TENANT_ID"

MCP_TOOL_MAPPING = {
    "lookup_login_activity": "lookup_login_activity_mcp",
}


class MCPExecutionError(RuntimeError):
    """Raised when MCP investigation execution fails."""


def validate_source_ip(source_ip: str) -> str:
    """Validate and canonicalize an investigation IP."""

    if (
        not isinstance(source_ip, str)
        or not source_ip.strip()
    ):
        raise ValueError(
            "A valid source IP address is required"
        )

    try:
        return str(
            ipaddress.ip_address(source_ip)
        )

    except ValueError as exc:
        raise ValueError(
            "Invalid source IP address"
        ) from exc


def validate_execution_scope(
    execution_mode: str,
    tenant_context: TenantContext | None,
) -> TenantContext | None:
    """Validate trusted execution mode and tenant scope."""

    if execution_mode == "legacy":

        if tenant_context is not None:
            raise TenantAuthorizationError(
                TenantSecurityReason.INVALID_TENANT_CONTEXT
            )

        return None

    if execution_mode == "tenant":

        return require_tenant_context(
            tenant_context
        )

    raise TenantAuthorizationError(
        TenantSecurityReason.INVALID_TENANT_CONTEXT
    )


def build_server_environment(
    execution_mode: str,
    tenant_context: TenantContext | None,
) -> dict:
    """Build explicit trusted MCP subprocess configuration."""

    context = validate_execution_scope(
        execution_mode,
        tenant_context,
    )

    environment = {
        MCP_MODE_ENV: execution_mode,
        MCP_TENANT_ENV: (
            context.tenant_id
            if context is not None
            else ""
        ),
    }

    return environment


def validate_mcp_response(
    data: dict,
    expected_ip: str,
    *,
    execution_mode: str = "legacy",
    tenant_context: TenantContext | None = None,
) -> dict:
    """Independently validate MCP investigation evidence."""

    context = validate_execution_scope(
        execution_mode,
        tenant_context,
    )

    if not isinstance(data, dict):
        raise MCPExecutionError(
            "Invalid MCP response format"
        )

    required_fields = {
        "source_ip",
        "matching_events",
        "event_count",
    }

    if context is not None:
        required_fields.update({
            "tenant_id",
            "account_id",
        })

    if not required_fields.issubset(data):
        raise MCPExecutionError(
            "Missing required MCP response fields"
        )

    if data["source_ip"] != expected_ip:
        raise MCPExecutionError(
            "MCP response source IP mismatch"
        )

    events = data["matching_events"]
    event_count = data["event_count"]

    if not isinstance(events, list):
        raise MCPExecutionError(
            "Invalid matching events format"
        )

    if type(event_count) is not int or event_count < 0:
        raise MCPExecutionError(
            "Invalid MCP event count"
        )

    if event_count != len(events):
        raise MCPExecutionError(
            "MCP event count mismatch"
        )

    if context is not None:

        expected_account = TENANT_ACCOUNT_REGISTRY[
            context.tenant_id
        ]

        if data["tenant_id"] != context.tenant_id:
            raise MCPExecutionError(
                "MCP response tenant scope mismatch"
            )

        if data["account_id"] != expected_account:
            raise MCPExecutionError(
                "MCP response account scope mismatch"
            )

    else:

        if (
            "tenant_id" in data
            or "account_id" in data
        ):
            raise MCPExecutionError(
                "Unexpected tenant-scoped MCP response"
            )

    for event in events:

        if not isinstance(event, dict):
            raise MCPExecutionError(
                "Invalid investigation event"
            )

        if event.get("source_ip") != expected_ip:
            raise MCPExecutionError(
                "Investigation event source IP mismatch"
            )

        if context is not None:

            if event.get("tenant_id") != context.tenant_id:
                raise MCPExecutionError(
                    "Investigation event tenant scope mismatch"
                )

            if event.get("account_id") != expected_account:
                raise MCPExecutionError(
                    "Investigation event account scope mismatch"
                )

        else:

            if (
                "tenant_id" in event
                or "account_id" in event
            ):
                raise MCPExecutionError(
                    "Unexpected tenant-scoped investigation event"
                )

    result = {
        "source_ip": expected_ip,
        "matching_events": events,
        "event_count": event_count,
    }

    if context is not None:

        validate_tenant_evidence(
            context,
            events,
        )

        result["tenant_id"] = context.tenant_id
        result["account_id"] = expected_account

    return result


async def call_mcp_tool(
    tool_name: str,
    parameters: dict,
    *,
    execution_mode: str = "legacy",
    tenant_context: TenantContext | None = None,
) -> dict:
    """Execute an authorized investigation through MCP."""

    context = validate_execution_scope(
        execution_mode,
        tenant_context,
    )

    if tool_name not in MCP_TOOL_MAPPING:
        raise ValueError(
            f"Unauthorized MCP tool: {tool_name}"
        )

    if not isinstance(parameters, dict):
        raise ValueError(
            "MCP parameters must be a dictionary"
        )

    if set(parameters) != {"source_ip"}:
        raise ValueError(
            "Invalid MCP tool parameters"
        )

    validated_ip = validate_source_ip(
        parameters["source_ip"]
    )

    environment = build_server_environment(
        execution_mode,
        context,
    )

    server_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "src.agents.mcp_server"],
        cwd=str(PROJECT_ROOT),
        env=environment,
    )

    try:

        async with asyncio.timeout(
            MCP_TIMEOUT_SECONDS
        ):

            async with stdio_client(
                server_params
            ) as (read_stream, write_stream):

                async with ClientSession(
                    read_stream,
                    write_stream,
                ) as session:

                    await session.initialize()

                    available_tools = await session.list_tools()

                    approved_tool = MCP_TOOL_MAPPING[
                        tool_name
                    ]

                    if approved_tool not in {
                        tool.name
                        for tool in available_tools.tools
                    }:
                        raise MCPExecutionError(
                            "Approved MCP tool is unavailable"
                        )

                    response = await session.call_tool(
                        approved_tool,
                        {
                            "source_ip": validated_ip,
                        },
                    )

                    if response.isError:
                        raise MCPExecutionError(
                            "MCP server rejected the investigation"
                        )

                    if len(response.content) != 1:
                        raise MCPExecutionError(
                            "Unexpected MCP response content"
                        )

                    response_text = getattr(
                        response.content[0],
                        "text",
                        None,
                    )

                    if not isinstance(response_text, str):
                        raise MCPExecutionError(
                            "MCP response does not contain text"
                        )

                    try:

                        data = json.loads(
                            response_text
                        )

                    except ValueError as exc:

                        raise MCPExecutionError(
                            "Invalid JSON returned by MCP server"
                        ) from exc

                    return validate_mcp_response(
                        data,
                        validated_ip,
                        execution_mode=execution_mode,
                        tenant_context=context,
                    )

    except TimeoutError as exc:

        raise MCPExecutionError(
            "MCP investigation timed out"
        ) from exc

    except MCPExecutionError:
        raise

    except Exception as exc:

        raise MCPExecutionError(
            f"MCP communication failed: {type(exc).__name__}"
        ) from exc


def execute_mcp_tool(
    tool_name: str,
    parameters: dict,
    *,
    execution_mode: str = "legacy",
    tenant_context: TenantContext | None = None,
) -> dict:
    """Synchronous wrapper for secure MCP execution."""

    try:

        asyncio.get_running_loop()

    except RuntimeError:

        return asyncio.run(
            call_mcp_tool(
                tool_name,
                parameters,
                execution_mode=execution_mode,
                tenant_context=tenant_context,
            )
        )

    raise MCPExecutionError(
        "Synchronous MCP execution cannot run inside "
        "an active asynchronous event loop"
    )