"""Scope-bound, append-only local investigation audit storage."""

import json
from pathlib import Path

from src.agents.tenant_context import TenantContext
from src.agents.investigation_scope import (
    scope_metadata,
    validate_investigation_scope,
)


def _ownership(context):
    if context is None:
        return {}
    return {"execution_mode": "tenant", **scope_metadata(context)}


def _validate_labels(record, context, *, required):
    if not isinstance(record, dict):
        raise ValueError("Invalid audit record structure")

    if context is None:
        if (
            "tenant_id" in record
            or "account_id" in record
            or record.get("execution_mode", "legacy") != "legacy"
        ):
            raise ValueError("Tenant metadata in legacy audit record")

    else:
        for key, value in _ownership(context).items():
            if (required or key in record) and record.get(key) != value:
                raise ValueError("Audit record scope mismatch")


def _validate_persisted(record, context):
    _validate_labels(record, context, required=True)

    if (
        not isinstance(record.get("investigation_id"), str)
        or not record["investigation_id"].strip()
        or type(record.get("event_index")) is not int
        or record["event_index"] < 0
    ):
        raise ValueError("Invalid audit record identity")


def read_audit_log(
    file_path,
    *,
    execution_mode="legacy",
    tenant_context: TenantContext | None = None,
):
    """Read the entire history; reject mixed or unlabelled tenant records."""

    context = validate_investigation_scope(
        execution_mode, tenant_context
    )

    records = []

    with Path(file_path).open("r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue

            record = json.loads(line)
            _validate_persisted(record, context)
            records.append(record)

    return records


def save_audit_log(
    state: dict,
    file_path: str | Path,
    *,
    execution_mode="legacy",
    tenant_context: TenantContext | None = None,
) -> None:
    """Write validated, scope-bound audit records without duplicates."""

    context = validate_investigation_scope(
        execution_mode, tenant_context
    )

    if not isinstance(state, dict):
        raise TypeError("Investigation state must be a dictionary.")

    _validate_labels(state, context, required=True)

    audit_log = state["audit_log"]
    investigation_id = state["investigation_id"]

    if not isinstance(audit_log, list):
        raise TypeError("Audit log must be a list.")

    pending = []

    for index, entry in enumerate(audit_log):
        _validate_labels(entry, context, required=False)

        record = {
            **entry,
            "investigation_id": investigation_id,
            "event_index": index,
            **_ownership(context),
        }

        _validate_persisted(record, context)
        pending.append(record)

    path = Path(file_path)

    existing = (
        read_audit_log(
            path,
            execution_mode=execution_mode,
            tenant_context=context,
        )
        if path.exists() else []
    )

    saved_events = {
        (record["investigation_id"], record["event_index"])
        for record in existing
    }

    new_lines = []

    for record in pending:
        key = (
            record["investigation_id"],
            record["event_index"],
        )

        if key not in saved_events:
            new_lines.append(json.dumps(record) + "\n")
            saved_events.add(key)

    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("a", encoding="utf-8") as file:
        file.writelines(new_lines)
