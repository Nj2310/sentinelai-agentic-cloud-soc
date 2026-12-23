"""Synthetic tenant boundary regression tests; no live AWS or LLM calls."""

import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.agents.agentic_workflow import run_agentic_investigation
from src.agents.investigation_scope import load_application_scope, scope_metadata
from src.agents.investigator import investigate_alert as direct_investigation
from src.agents.mcp_client import MCPExecutionError
from src.agents.tenant_context import (
    TenantAuthorizationError,
    TenantSecurityReason,
    create_tenant_context,
)
from src.agents.tenant_evidence import lookup_tenant_login_activity
from src.agents.tool_executor import execute_tool
from src.aws_config import AWSConfig
from src.soc_pipeline import run_soc_pipeline, tenant_artifact_path


IP = "198.51.100.50"
TOOL = "lookup_login_activity"

TENANTS = [
    ("tenant-a", "111111111111", "alice-admin", "bob-admin"),
    ("tenant-b", "222222222222", "bob-admin", "alice-admin"),
]


def alert():
    return {
        "alert_id": "test-tenant-alert",
        "alert_type": "BRUTE_FORCE",
        "severity": "HIGH",
        "source_ip": IP,
    }


def model_response(parameters=None):
    return SimpleNamespace(
        message=SimpleNamespace(
            content=json.dumps({
                "tool_name": TOOL,
                "parameters": {"source_ip": IP} if parameters is None else parameters,
            })
        )
    )


def assert_scoped(result, tenant, account, username, other_username):
    assert result["tenant_id"] == tenant
    assert result["account_id"] == account
    assert result["source_ip"] == IP
    assert result["event_count"] == len(result["matching_events"])
    assert result["event_count"] == 6

    assert all(
        event["tenant_id"] == tenant
        and event["account_id"] == account
        and event["source_ip"] == IP
        for event in result["matching_events"]
    )

    usernames = {
        event.get("username")
        for event in result["matching_events"]
    }

    assert username in usernames
    assert other_username not in usernames


@pytest.mark.parametrize("tenant,account,username,other_username", TENANTS)
def test_agent_real_mcp_isolation(tenant, account, username, other_username):
    context = create_tenant_context(tenant)
    trusted_alert = {**alert(), **scope_metadata(context)}

    with patch(
        "src.agents.tool_selector.chat",
        return_value=model_response(),
    ) as chat:

        result = run_agentic_investigation(
            trusted_alert,
            execution_mode="tenant",
            tenant_context=context,
        )

    assert result["status"] == "completed", result.get("error")

    evidence = result["tool_execution"]["result"]

    assert_scoped(evidence, tenant, account, username, other_username)

    assert result["selection"]["parameters"] == {"source_ip": IP}
    assert result["investigation_state"]["tenant_id"] == tenant

    messages = chat.call_args.kwargs["messages"]
    model_alert = json.loads(messages[1]["content"])["alert"]

    assert set(model_alert) == {
        "alert_type", "severity", "source_ip"
    }


@pytest.mark.parametrize(
    "mode,tenant_context,reason",
    [
        ("tenant", None, TenantSecurityReason.MISSING_TENANT_CONTEXT),
        ("tenant", {"tenant_id": "tenant-a"}, TenantSecurityReason.INVALID_TENANT_CONTEXT),
        ("legacy", create_tenant_context("tenant-a"), TenantSecurityReason.INVALID_TENANT_CONTEXT),
        ("incorrect", None, TenantSecurityReason.INVALID_TENANT_CONTEXT),
    ],
)
def test_agent_scope_denied_before_model(mode, tenant_context, reason):

    with patch(
        "src.agents.agentic_workflow.select_investigation_tool"
    ) as selector, patch(
        "src.agents.tool_executor.execute_mcp_tool"
    ) as mcp:

        result = run_agentic_investigation(
            alert(),
            execution_mode=mode,
            tenant_context=tenant_context,
        )

    assert result["status"] == "failed"
    assert result["tool_execution"] is None
    assert result["investigation_state"]["tool_attempts"] == 0

    assert any(
        entry.get("reason_code") == reason.value
        for entry in result["investigation_state"]["audit_log"]
    )

    selector.assert_not_called()
    mcp.assert_not_called()


@pytest.mark.parametrize(
    "labels",
    [
        {"tenant_id": "tenant-b"},
        {"account_id": "222222222222"},
    ],
)
def test_conflicting_alert_scope_rejected(labels):
    context = create_tenant_context("tenant-a")

    with patch(
        "src.agents.agentic_workflow.select_investigation_tool"
    ) as selector:

        result = run_agentic_investigation(
            {**alert(), **labels},
            execution_mode="tenant",
            tenant_context=context,
        )

    assert result["status"] == "failed"
    assert result["tool_execution"] is None

    assert any(
        entry.get("reason_code") == "tenant_scope_mismatch"
        for entry in result["investigation_state"]["audit_log"]
    )

    selector.assert_not_called()


def test_labeled_alert_cannot_use_legacy_default():

    with patch(
        "src.agents.agentic_workflow.select_investigation_tool"
    ) as selector:

        result = run_agentic_investigation(
            {**alert(), "tenant_id": "tenant-a"}
        )

    assert result["status"] == "failed"
    assert result["tool_execution"] is None

    selector.assert_not_called()


def test_model_generated_tenant_argument_denied():

    context = create_tenant_context("tenant-a")

    with patch(
        "src.agents.tool_selector.chat",
        return_value=model_response({
            "source_ip": IP,
            "tenant_id": "tenant-b",
        }),
    ), patch(
        "src.agents.tool_executor.execute_mcp_tool"
    ) as mcp:

        result = run_agentic_investigation(
            alert(),
            execution_mode="tenant",
            tenant_context=context,
        )

    assert result["status"] == "failed"
    assert result["tool_execution"] is None

    mcp.assert_not_called()


def test_executor_rechecks_mcp_response_scope():

    context = create_tenant_context("tenant-a")
    other = create_tenant_context("tenant-b")

    wrong_result = lookup_tenant_login_activity(
        IP, tenant_context=other
    )

    with patch(
        "src.agents.tool_executor.execute_mcp_tool",
        return_value=wrong_result,
    ) as mcp:

        with pytest.raises(
            MCPExecutionError,
            match="tenant scope mismatch",
        ):

            execute_tool(
                TOOL,
                {"source_ip": IP},
                trusted_alert=alert(),
                execution_mode="tenant",
                tenant_context=context,
            )

    mcp.assert_called_once_with(
        tool_name=TOOL,
        parameters={"source_ip": IP},
        execution_mode="tenant",
        tenant_context=context,
    )


def test_executor_missing_context_blocks_transport():

    with patch(
        "src.agents.tool_executor.execute_mcp_tool"
    ) as mcp:

        with pytest.raises(TenantAuthorizationError) as error:

            execute_tool(
                TOOL,
                {"source_ip": IP},
                trusted_alert=alert(),
                execution_mode="tenant",
            )

    assert error.value.reason == (
        TenantSecurityReason.MISSING_TENANT_CONTEXT
    )

    mcp.assert_not_called()


def test_tenant_transport_failure_does_not_retry_legacy():

    context = create_tenant_context("tenant-a")

    with patch(
        "src.agents.tool_selector.chat",
        return_value=model_response(),
    ), patch(
        "src.agents.tool_executor.execute_mcp_tool",
        side_effect=MCPExecutionError("synthetic failure"),
    ) as mcp:

        result = run_agentic_investigation(
            alert(),
            execution_mode="tenant",
            tenant_context=context,
        )

    assert result["status"] == "failed"
    assert result["tool_execution"] is None
    assert result["investigation_state"]["tool_attempts"] == 1

    mcp.assert_called_once_with(
        tool_name=TOOL,
        parameters={"source_ip": IP},
        execution_mode="tenant",
        tenant_context=context,
    )


@pytest.mark.parametrize("tenant,account,username,other_username", TENANTS)
def test_direct_investigator_no_legacy_lookup(
    tenant, account, username, other_username
):

    context = create_tenant_context(tenant)

    iam_alert = {
        **alert(),
        "alert_type": "IAM_SELF_ACCESS_KEY_CREATION",
    }

    with patch(
        "src.agents.investigator.lookup_login_activity"
    ) as legacy:

        result = direct_investigation(
            iam_alert,
            execution_mode="tenant",
            tenant_context=context,
        )

    legacy.assert_not_called()

    assert result["status"] == "investigation_complete"

    assert_scoped(
        result["login_evidence"],
        tenant,
        account,
        username,
        other_username,
    )


@pytest.mark.parametrize(
    "mode,labels",
    [
        ("tenant", {}),
        ("legacy", {"tenant_id": "tenant-a"}),
    ],
)
def test_direct_investigator_no_scope_denied(mode, labels):

    with patch(
        "src.agents.investigator.lookup_login_activity"
    ) as legacy:

        with pytest.raises(TenantAuthorizationError):

            direct_investigation(
                {**alert(), **labels},
                execution_mode=mode,
            )

    legacy.assert_not_called()


def test_pipeline_real_tenant_runs_use_separate_artifacts(tmp_path):

    output = tmp_path / "soc_results.json"
    audit = tmp_path / "audit.jsonl"

    output.write_text("legacy snapshot", encoding="utf-8")
    audit.write_text("legacy audit", encoding="utf-8")

    with (
        patch("src.soc_pipeline.fetch_cloudtrail_events") as aws,
        patch("src.soc_pipeline.parse_cloudtrail_logs") as legacy_login,
        patch("src.soc_pipeline.parse_iam_events") as legacy_iam,
        patch("src.agents.tool_selector.chat", return_value=model_response()),
    ):

        for tenant, account, username, other_username in TENANTS:

            context = create_tenant_context(tenant)

            result = run_soc_pipeline(
                output_path=output,
                audit_file_path=audit,
                config=AWSConfig(),
                execution_mode="tenant",
                tenant_context=context,
            )

            assert result["source_metadata"]["tenant_id"] == tenant
            assert result["source_metadata"]["account_id"] == account
            assert result["source_metadata"]["synthetic_dataset"] == "tenant"

            assert result["alerts"]

            assert all(
                item["tenant_id"] == tenant
                and item["account_id"] == account
                for item in result["alerts"] + result["investigations"]
            )

            completed = [
                item for item in result["investigations"]
                if item["status"] == "completed"
            ]

            assert completed

            for item in completed:

                evidence = item["tool_execution"]["result"]

                if evidence["source_ip"] == IP:

                    assert_scoped(
                        evidence,
                        tenant,
                        account,
                        username,
                        other_username,
                    )

            assert any(
                item["tool_execution"]["result"]["source_ip"] == IP
                for item in completed
            )

            for item in result["investigations"]:

                if item["status"] == "manual_review_required":

                    assert item["tool_execution"] is None

            output_file = tenant_artifact_path(output, context)
            audit_file = tenant_artifact_path(audit, context)

            assert json.loads(
                output_file.read_text(encoding="utf-8")
            ) == result

            assert audit_file.is_file()

    aws.assert_not_called()
    legacy_login.assert_not_called()
    legacy_iam.assert_not_called()

    assert output.read_text(encoding="utf-8") == "legacy snapshot"
    assert audit.read_text(encoding="utf-8") == "legacy audit"


@pytest.mark.parametrize(
    "config",
    [
        AWSConfig(data_source="aws"),
        AWSConfig(synthetic_dataset="advanced"),
    ],
)
def test_pipeline_rejects_mixed_tenant_and_data_modes(config, tmp_path):

    with patch(
        "src.soc_pipeline.fetch_cloudtrail_events"
    ) as aws, patch(
        "src.soc_pipeline.load_tenant_login_events"
    ) as tenant_loader:

        with pytest.raises(TenantAuthorizationError):

            run_soc_pipeline(
                config=config,
                output_path=tmp_path / "soc.json",
                execution_mode="tenant",
                tenant_context=create_tenant_context("tenant-a"),
            )

    aws.assert_not_called()
    tenant_loader.assert_not_called()

    assert not (tmp_path / "soc.json").exists()


@pytest.mark.parametrize(
    "mode,tenant_id,expected",
    [
        (None, None, "legacy"),
        ("tenant", "tenant-a", "tenant-a"),
        ("tenant", "tenant-b", "tenant-b"),
        ("tenant", None, None),
        ("legacy", "tenant-a", None),
        (None, "tenant-a", None),
        ("tenant", "unknown", None),
        ("invalid", None, None),
    ],
)
def test_trusted_operator_scope(
    monkeypatch, mode, tenant_id, expected
):

    for key, value in [
        ("SENTINELAI_EXECUTION_MODE", mode),
        ("SENTINELAI_TENANT_ID", tenant_id),
    ]:

        if value is None:

            monkeypatch.delenv(key, raising=False)

        else:

            monkeypatch.setenv(key, value)

    if expected is None:

        with pytest.raises(TenantAuthorizationError):

            load_application_scope()

    else:

        parsed_mode, context = load_application_scope()

        if expected == "legacy":

            assert parsed_mode == "legacy"
            assert context is None

        else:

            assert parsed_mode == "tenant"
            assert context.tenant_id == expected


def test_pipeline_missing_context_fails_before_ingestion(tmp_path):

    with patch(
        "src.soc_pipeline.load_tenant_login_events"
    ) as scoped, patch(
        "src.soc_pipeline.parse_cloudtrail_logs"
    ) as legacy, patch(
        "src.soc_pipeline.fetch_cloudtrail_events"
    ) as aws:

        with pytest.raises(TenantAuthorizationError) as error:

            run_soc_pipeline(
                config=AWSConfig(),
                execution_mode="tenant",
                output_path=tmp_path / "soc.json",
            )

    assert error.value.reason == (
        TenantSecurityReason.MISSING_TENANT_CONTEXT
    )

    scoped.assert_not_called()
    legacy.assert_not_called()
    aws.assert_not_called()


def test_pipeline_tenant_ingestion_failure_never_falls_back(tmp_path):

    context = create_tenant_context("tenant-a")

    path = tmp_path / "soc.json"
    tenant_path = tenant_artifact_path(path, context)

    tenant_path.parent.mkdir(parents=True)

    tenant_path.write_text(
        "previous tenant snapshot",
        encoding="utf-8",
    )

    with patch(
        "src.soc_pipeline.load_tenant_login_events",
        side_effect=TenantAuthorizationError(
            TenantSecurityReason.INVALID_TENANT_EVIDENCE
        ),
    ), patch(
        "src.soc_pipeline.parse_cloudtrail_logs"
    ) as legacy:

        with pytest.raises(TenantAuthorizationError):

            run_soc_pipeline(
                config=AWSConfig(),
                execution_mode="tenant",
                tenant_context=context,
                output_path=path,
            )

    legacy.assert_not_called()

    assert tenant_path.read_text(
        encoding="utf-8"
    ) == "previous tenant snapshot"

    assert not path.exists()


def test_direct_investigator_conflicting_scope_denied():

    context = create_tenant_context("tenant-a")

    with patch(
        "src.agents.investigator.lookup_login_activity"
    ) as legacy, patch(
        "src.agents.investigator.lookup_tenant_login_activity"
    ) as scoped:

        with pytest.raises(TenantAuthorizationError) as error:

            direct_investigation(
                {**alert(), "tenant_id": "tenant-b"},
                execution_mode="tenant",
                tenant_context=context,
            )

    assert error.value.reason == (
        TenantSecurityReason.TENANT_SCOPE_MISMATCH
    )

    legacy.assert_not_called()
    scoped.assert_not_called()