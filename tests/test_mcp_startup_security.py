"""
Regression tests for secure MCP server initialization.

Module imports must not authorize evidence access.
Invalid startup configuration must fail closed.
"""

from unittest.mock import patch

import pytest

from src.agents import mcp_server

from src.agents.tenant_context import (
    TenantAuthorizationError,
    TenantSecurityReason,
)


SOURCE_IP = "198.51.100.50"


@pytest.fixture(autouse=True)
def reset_execution_scope(monkeypatch):

    monkeypatch.setattr(
        mcp_server,
        "EXECUTION_MODE",
        None,
    )

    monkeypatch.setattr(
        mcp_server,
        "EXECUTION_TENANT_CONTEXT",
        None,
    )

    monkeypatch.delenv(
        mcp_server.MCP_MODE_ENV,
        raising=False,
    )

    monkeypatch.delenv(
        mcp_server.MCP_TENANT_ENV,
        raising=False,
    )


def test_uninitialized_server_denies_evidence_access():

    with patch.object(
        mcp_server,
        "lookup_login_activity",
    ) as legacy_lookup, patch.object(
        mcp_server,
        "lookup_tenant_login_activity",
    ) as tenant_lookup:

        with pytest.raises(
            TenantAuthorizationError
        ) as error:

            mcp_server.lookup_login_activity_mcp(
                SOURCE_IP
            )

        assert error.value.reason == (
            TenantSecurityReason.INVALID_TENANT_CONTEXT
        )

        legacy_lookup.assert_not_called()
        tenant_lookup.assert_not_called()


@pytest.mark.parametrize(
    "mode, tenant_id, expected_reason",
    [
        (
            None,
            None,
            TenantSecurityReason.INVALID_TENANT_CONTEXT,
        ),
        (
            "invalid",
            None,
            TenantSecurityReason.INVALID_TENANT_CONTEXT,
        ),
        (
            "tenant",
            None,
            TenantSecurityReason.MISSING_TENANT_CONTEXT,
        ),
        (
            "legacy",
            "tenant-a",
            TenantSecurityReason.INVALID_TENANT_CONTEXT,
        ),
    ],
)
def test_invalid_startup_configuration_rejected(
    monkeypatch,
    mode,
    tenant_id,
    expected_reason,
):

    if mode is not None:

        monkeypatch.setenv(
            mcp_server.MCP_MODE_ENV,
            mode,
        )

    if tenant_id is not None:

        monkeypatch.setenv(
            mcp_server.MCP_TENANT_ENV,
            tenant_id,
        )

    with pytest.raises(
        TenantAuthorizationError
    ) as error:

        mcp_server.initialize_execution_context()

    assert error.value.reason == expected_reason

    assert mcp_server.EXECUTION_MODE is None

    assert (
        mcp_server.EXECUTION_TENANT_CONTEXT is None
    )


def test_explicit_legacy_startup(monkeypatch):

    monkeypatch.setenv(
        mcp_server.MCP_MODE_ENV,
        "legacy",
    )

    mcp_server.initialize_execution_context()

    assert mcp_server.EXECUTION_MODE == "legacy"

    assert (
        mcp_server.EXECUTION_TENANT_CONTEXT is None
    )

    with patch.object(
        mcp_server,
        "lookup_login_activity",
        return_value={"event_count": 0},
    ) as legacy_lookup, patch.object(
        mcp_server,
        "lookup_tenant_login_activity",
    ) as tenant_lookup:

        mcp_server.lookup_login_activity_mcp(
            SOURCE_IP
        )

        legacy_lookup.assert_called_once_with(
            SOURCE_IP
        )

        tenant_lookup.assert_not_called()


@pytest.mark.parametrize(
    "tenant_id",
    ["tenant-a", "tenant-b"],
)
def test_authorized_tenant_startup(
    monkeypatch,
    tenant_id,
):

    monkeypatch.setenv(
        mcp_server.MCP_MODE_ENV,
        "tenant",
    )

    monkeypatch.setenv(
        mcp_server.MCP_TENANT_ENV,
        tenant_id,
    )

    mcp_server.initialize_execution_context()

    assert mcp_server.EXECUTION_MODE == "tenant"

    context = (
        mcp_server.EXECUTION_TENANT_CONTEXT
    )

    assert context is not None

    assert context.tenant_id == tenant_id

    with patch.object(
        mcp_server,
        "lookup_login_activity",
    ) as legacy_lookup, patch.object(
        mcp_server,
        "lookup_tenant_login_activity",
        return_value={"event_count": 0},
    ) as tenant_lookup:

        mcp_server.lookup_login_activity_mcp(
            SOURCE_IP
        )

        tenant_lookup.assert_called_once_with(
            SOURCE_IP,
            tenant_context=context,
        )

        legacy_lookup.assert_not_called()


def test_failed_initialization_clears_previous_scope(
    monkeypatch,
):

    monkeypatch.setenv(
        mcp_server.MCP_MODE_ENV,
        "tenant",
    )

    monkeypatch.setenv(
        mcp_server.MCP_TENANT_ENV,
        "tenant-a",
    )

    mcp_server.initialize_execution_context()

    assert mcp_server.EXECUTION_MODE == "tenant"

    monkeypatch.delenv(
        mcp_server.MCP_MODE_ENV
    )

    with pytest.raises(TenantAuthorizationError):

        mcp_server.initialize_execution_context()

    assert mcp_server.EXECUTION_MODE is None

    assert (
        mcp_server.EXECUTION_TENANT_CONTEXT is None
    )

    with pytest.raises(TenantAuthorizationError):

        mcp_server.lookup_login_activity_mcp(
            SOURCE_IP
        )