"""Regression tests for tenant-scoped snapshots and audit history."""

import json
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.agents.agentic_workflow import run_agentic_investigation
from src.agents.audit_storage import read_audit_log, save_audit_log
from src.agents.investigation_scope import scope_metadata
from src.agents.investigation_state import (
    create_investigation_state,
    update_investigation_state,
)
from src.agents.tenant_context import create_tenant_context
from src.aws_config import AWSConfig
from src.dashboard_scope import dashboard_paths, validate_snapshot_scope
from src.soc_pipeline import run_soc_pipeline


def scope(tenant):
    context = create_tenant_context(tenant) if tenant else None

    return {
        "execution_mode": "tenant" if context else "legacy",
        "tenant_context": context,
    }


def make_snapshot(tenant):

    context = create_tenant_context(tenant)
    labels = scope_metadata(context)

    alert = {
        "alert_id": "synthetic-alert",
        "alert_type": "BRUTE_FORCE",
        "source_ip": "198.51.100.50",
        **labels,
    }

    evidence = {
        **labels,
        "source_ip": "198.51.100.50",
        "event_count": 1,
        "matching_events": [
            {
                **labels,
                "source_ip": "198.51.100.50",
            }
        ],
    }

    execution = {
        "result": evidence,
    }

    return {
        "source_metadata": {
            **labels,
            "mode": "synthetic",
            "synthetic_dataset": "tenant",
            "execution_mode": "tenant",
        },
        "alerts": [alert],
        "investigations": [
            {
                **labels,
                "alert_id": alert["alert_id"],
                "status": "completed",
                "tool_execution": execution,
                "investigation_state": {
                    **labels,
                    "execution_mode": "tenant",
                    "alert": deepcopy(alert),
                    "tool_executions": [
                        deepcopy(execution)
                    ],
                },
            }
        ],
    }


def make_state(tenant):

    state = create_investigation_state({
        "alert_type": "BRUTE_FORCE",
        "source_ip": "198.51.100.50",
    })

    if tenant:
        state.update(
            scope_metadata(create_tenant_context(tenant))
        )
        state["execution_mode"] = "tenant"

    update_investigation_state(
        state,
        "selecting_tool",
        "tool_selection",
    )

    return state


@pytest.mark.parametrize("tenant", [None, "tenant-a", "tenant-b"])
def test_dashboard_paths_are_scope_bound(tmp_path, tenant):

    snapshot = tmp_path / "dashboard" / "soc_results.json"
    audit = tmp_path / "reports" / "investigation_audit.jsonl"

    selected_snapshot, selected_audit = dashboard_paths(
        snapshot, audit, **scope(tenant)
    )

    if tenant:
        assert selected_snapshot == (
            snapshot.parent / "tenants" / tenant / snapshot.name
        )
        assert selected_audit == (
            audit.parent / "tenants" / tenant / audit.name
        )
    else:
        assert selected_snapshot == snapshot
        assert selected_audit == audit


@pytest.mark.parametrize("tenant", ["tenant-a", "tenant-b"])
def test_valid_tenant_snapshot(tenant):

    results = make_snapshot(tenant)

    assert validate_snapshot_scope(
        results, **scope(tenant)
    ) == results


@pytest.mark.parametrize(
    "path,key,value",
    [
        (("source_metadata",), "tenant_id", "tenant-b"),
        (("source_metadata",), "account_id", "222222222222"),
        (("source_metadata",), "tenant_id", None),
        (("alerts", 0), "tenant_id", "tenant-b"),
        (("investigations", 0), "account_id", "222222222222"),
        (
            ("investigations", 0, "investigation_state"),
            "tenant_id", "tenant-b",
        ),
        (
            ("investigations", 0, "investigation_state", "alert"),
            "tenant_id", "tenant-b",
        ),
        (
            ("investigations", 0, "tool_execution", "result"),
            "account_id", "222222222222",
        ),
        (
            ("investigations", 0, "tool_execution", "result",
             "matching_events", 0),
            "tenant_id", "tenant-b",
        ),
        (
            ("investigations", 0, "investigation_state",
             "tool_executions", 0, "result"),
            "tenant_id", "tenant-b",
        ),
    ],
)
def test_snapshot_tampering_rejected(path, key, value):

    results = make_snapshot("tenant-a")

    node = results

    for part in path:
        node = node[part]

    if value is None:
        node.pop(key)
    else:
        node[key] = value

    with pytest.raises(ValueError):
        validate_snapshot_scope(
            results, **scope("tenant-a")
        )


def test_legacy_dashboard_rejects_tenant_snapshot():

    with pytest.raises(ValueError):
        validate_snapshot_scope(
            make_snapshot("tenant-a")
        )


def test_dashboard_requires_tenant_context(tmp_path):

    with pytest.raises(ValueError):
        dashboard_paths(
            tmp_path / "soc.json",
            tmp_path / "audit.jsonl",
            execution_mode="tenant",
        )


@pytest.mark.parametrize("tenant", ["tenant-a", "tenant-b"])
def test_audit_records_have_trusted_metadata(tmp_path, tenant):

    state = make_state(tenant)
    path = tmp_path / "audit.jsonl"

    save_audit_log(state, path, **scope(tenant))
    save_audit_log(state, path, **scope(tenant))

    records = read_audit_log(path, **scope(tenant))

    assert len(records) == 1
    assert records[0]["execution_mode"] == "tenant"

    labels = scope_metadata(
        create_tenant_context(tenant)
    )

    assert records[0]["tenant_id"] == labels["tenant_id"]
    assert records[0]["account_id"] == labels["account_id"]


@pytest.mark.parametrize(
    "existing_tenant,requested_tenant",
    [
        ("tenant-b", "tenant-a"),
        (None, "tenant-a"),
        ("tenant-a", None),
    ],
)
def test_mixed_audit_history_rejected(
    tmp_path, existing_tenant, requested_tenant
):

    path = tmp_path / "audit.jsonl"

    save_audit_log(
        make_state(existing_tenant),
        path,
        **scope(existing_tenant),
    )

    original = path.read_bytes()

    with pytest.raises(ValueError):
        read_audit_log(
            path, **scope(requested_tenant)
        )

    with pytest.raises(ValueError):
        save_audit_log(
            make_state(requested_tenant),
            path,
            **scope(requested_tenant),
        )

    assert path.read_bytes() == original


@pytest.mark.parametrize(
    "field,value",
    [
        ("tenant_id", "tenant-b"),
        ("account_id", "222222222222"),
    ],
)
def test_conflicting_audit_entry_denied(tmp_path, field, value):

    state = make_state("tenant-a")
    state["audit_log"][0][field] = value

    path = tmp_path / "audit.jsonl"

    with pytest.raises(ValueError):
        save_audit_log(
            state, path, **scope("tenant-a")
        )

    assert not path.exists()


def test_invalid_scope_cannot_write_audit(tmp_path):

    path = tmp_path / "audit.jsonl"

    result = run_agentic_investigation(
        {
            "alert_type": "BRUTE_FORCE",
            "severity": "HIGH",
            "source_ip": "198.51.100.50",
        },
        audit_file_path=path,
        execution_mode="tenant",
    )

    assert result["status"] == "failed"

    persistence = result["investigation_state"]["audit_persistence"]

    assert persistence["status"] == "failed"
    assert not path.exists()


def test_scope_conflict_denial_audit_uses_authorized_tenant(tmp_path):

    path = tmp_path / "audit.jsonl"

    result = run_agentic_investigation(
        {
            "alert_type": "BRUTE_FORCE",
            "severity": "HIGH",
            "source_ip": "198.51.100.50",
            "tenant_id": "tenant-b",
        },
        audit_file_path=path,
        **scope("tenant-a"),
    )

    assert result["status"] == "failed"

    records = read_audit_log(
        path, **scope("tenant-a")
    )

    assert records
    assert all(
        record["tenant_id"] == "tenant-a"
        for record in records
    )

    assert any(
        record.get("reason_code") == "tenant_scope_mismatch"
        for record in records
    )


@pytest.mark.parametrize("tenant", ["tenant-a", "tenant-b"])
def test_pipeline_snapshot_and_audit_end_to_end(tmp_path, tenant):

    output = tmp_path / "soc_results.json"
    audit = tmp_path / "audit.jsonl"

    response = SimpleNamespace(
        message=SimpleNamespace(
            content=json.dumps({
                "tool_name": "lookup_login_activity",
                "parameters": {
                    "source_ip": "198.51.100.50"
                },
            })
        )
    )

    with patch(
        "src.agents.tool_selector.chat",
        return_value=response,
    ):

        results = run_soc_pipeline(
            output_path=output,
            audit_file_path=audit,
            config=AWSConfig(),
            **scope(tenant),
        )

    selected_output, selected_audit = dashboard_paths(
        output, audit, **scope(tenant)
    )

    snapshot = json.loads(
        selected_output.read_text(encoding="utf-8")
    )

    assert snapshot == results

    assert validate_snapshot_scope(
        snapshot, **scope(tenant)
    ) == snapshot

    records = read_audit_log(
        selected_audit, **scope(tenant)
    )

    assert records

    assert all(
        record["tenant_id"] == tenant
        for record in records
    )

    assert results["summary"]["completed_investigations"] >= 1
    assert results["summary"]["audit_persistence_failures"] == 0

    assert not output.exists()
    assert not audit.exists()
