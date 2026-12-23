"""Adversarial regression tests for synthetic tenant isolation."""

import asyncio
import json
import os
import subprocess
import sys

from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from src.agents.mcp_client import (
    MCPExecutionError,
    build_server_environment,
    execute_mcp_tool,
    validate_mcp_response,
)

from src.agents.tenant_context import create_tenant_context
from src.agents.tenant_evidence import lookup_tenant_login_activity


ROOT = Path(__file__).resolve().parents[1]
IP = "198.51.100.50"
TOOL = "lookup_login_activity"

MODE_ENV = "SENTINELAI_MCP_MODE"
TENANT_ENV = "SENTINELAI_MCP_TENANT_ID"


def evidence(tenant):
    return lookup_tenant_login_activity(
        IP,
        tenant_context=create_tenant_context(tenant),
    )


def assert_tenant_scope(result, tenant):
    account = {
        "tenant-a": "111111111111",
        "tenant-b": "222222222222",
    }[tenant]

    assert result["tenant_id"] == tenant
    assert result["account_id"] == account
    assert result["event_count"] == 6
    assert len(result["matching_events"]) == 6

    assert all(
        event["tenant_id"] == tenant
        and event["account_id"] == account
        and event["source_ip"] == IP
        for event in result["matching_events"]
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "header_tenant",
        "header_account",
        "event_tenant",
        "event_account",
        "missing_header",
        "missing_event_account",
        "mixed_tenant_event",
        "wrong_event_ip",
    ],
)
def test_cross_tenant_response_tampering(mutation):

    context = create_tenant_context("tenant-a")
    result = deepcopy(evidence("tenant-a"))

    if mutation == "header_tenant":
        result["tenant_id"] = "tenant-b"

    elif mutation == "header_account":
        result["account_id"] = "222222222222"

    elif mutation == "event_tenant":
        result["matching_events"][0]["tenant_id"] = "tenant-b"

    elif mutation == "event_account":
        result["matching_events"][0]["account_id"] = "222222222222"

    elif mutation == "missing_header":
        del result["tenant_id"]

    elif mutation == "missing_event_account":
        del result["matching_events"][0]["account_id"]

    elif mutation == "mixed_tenant_event":
        result["matching_events"].append(
            evidence("tenant-b")["matching_events"][0]
        )
        result["event_count"] += 1

    elif mutation == "wrong_event_ip":
        result["matching_events"][0]["source_ip"] = "203.0.113.10"

    with pytest.raises(MCPExecutionError):
        validate_mcp_response(
            result,
            IP,
            execution_mode="tenant",
            tenant_context=context,
        )


@pytest.mark.parametrize("location", ["header", "event"])
def test_legacy_rejects_tenant_metadata(location):

    result = {
        "source_ip": IP,
        "matching_events": [],
        "event_count": 0,
    }

    if location == "header":
        result["tenant_id"] = "tenant-a"
    else:
        result["matching_events"] = [
            {
                "source_ip": IP,
                "tenant_id": "tenant-a",
            }
        ]
        result["event_count"] = 1

    with pytest.raises(MCPExecutionError):
        validate_mcp_response(result, IP)


@pytest.mark.parametrize(
    "field,value",
    [
        ("tenant_id", "tenant-b"),
        ("account_id", "222222222222"),
        ("execution_mode", "legacy"),
        ("path", "data/cloudtrail/tenants/tenant-b"),
    ],
)
def test_tool_argument_injection_blocks_transport(field, value):

    context = create_tenant_context("tenant-a")

    with patch(
        "src.agents.mcp_client.stdio_client"
    ) as transport:

        with pytest.raises(ValueError):
            execute_mcp_tool(
                TOOL,
                {"source_ip": IP, field: value},
                execution_mode="tenant",
                tenant_context=context,
            )

    transport.assert_not_called()


@pytest.mark.parametrize(
    "mode,tenant,reason",
    [
        (None, None, "invalid_tenant_context"),
        ("tenant", None, "missing_tenant_context"),
        ("legacy", "tenant-a", "invalid_tenant_context"),
        ("tenant", "unknown-tenant", "unknown_tenant"),
    ],
)
def test_real_mcp_startup_rejects_invalid_scope(
    mode, tenant, reason
):

    environment = os.environ.copy()

    environment.pop(MODE_ENV, None)
    environment.pop(TENANT_ENV, None)

    if mode is not None:
        environment[MODE_ENV] = mode

    if tenant is not None:
        environment[TENANT_ENV] = tenant

    process = subprocess.run(
        [sys.executable, "-m", "src.agents.mcp_server"],
        cwd=ROOT,
        env=environment,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert process.returncode != 0
    assert reason in process.stderr


@pytest.mark.parametrize(
    "tenant,other,other_account",
    [
        ("tenant-a", "tenant-b", "222222222222"),
        ("tenant-b", "tenant-a", "111111111111"),
    ],
)
def test_direct_stdio_injection_cannot_change_scope(
    tenant, other, other_account
):

    context = create_tenant_context(tenant)

    async def run_check():

        server_params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "src.agents.mcp_server"],
            cwd=str(ROOT),
            env=build_server_environment(
                "tenant",
                context,
            ),
        )

        async with asyncio.timeout(30):

            async with stdio_client(
                server_params
            ) as (read, write):

                async with ClientSession(
                    read, write
                ) as session:

                    await session.initialize()

                    tools = await session.list_tools()

                    assert len(tools.tools) == 1

                    tool = tools.tools[0]

                    assert tool.name == "lookup_login_activity_mcp"

                    assert set(
                        tool.inputSchema.get("properties", {})
                    ) == {"source_ip"}

                    injected = await session.call_tool(
                        tool.name,
                        {
                            "source_ip": IP,
                            "tenant_id": other,
                            "account_id": other_account,
                            "execution_mode": "legacy",
                        },
                    )

                    # A direct protocol request may be rejected
                    # or extra fields may be ignored. Neither
                    # outcome may change the authorized tenant.

                    if not injected.isError:
                        injected_data = json.loads(
                            injected.content[0].text
                        )

                        verified = validate_mcp_response(
                            injected_data,
                            IP,
                            execution_mode="tenant",
                            tenant_context=context,
                        )

                        assert_tenant_scope(verified, tenant)

                    # Confirm that authorization remains unchanged
                    # after the attempted scope manipulation.

                    legitimate = await session.call_tool(
                        tool.name,
                        {"source_ip": IP},
                    )

                    assert not legitimate.isError

                    verified = validate_mcp_response(
                        json.loads(legitimate.content[0].text),
                        IP,
                        execution_mode="tenant",
                        tenant_context=context,
                    )

                    assert_tenant_scope(verified, tenant)

    asyncio.run(run_check())


@pytest.mark.parametrize("mode", ["tenant", "legacy"])
def test_parent_environment_cannot_override_trusted_scope(
    monkeypatch, mode
):

    monkeypatch.setenv(MODE_ENV, "tenant")
    monkeypatch.setenv(TENANT_ENV, "tenant-b")

    context = (
        create_tenant_context("tenant-a")
        if mode == "tenant"
        else None
    )

    result = execute_mcp_tool(
        TOOL,
        {"source_ip": IP},
        execution_mode=mode,
        tenant_context=context,
    )

    if mode == "tenant":
        assert_tenant_scope(result, "tenant-a")
    else:
        assert result["event_count"] == 5
        assert "tenant_id" not in result
        assert "account_id" not in result
