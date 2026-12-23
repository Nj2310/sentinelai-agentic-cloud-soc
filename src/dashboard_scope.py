"""Read-side scope checks for saved SOC snapshots."""

from pathlib import Path

from src.agents.tenant_context import TenantContext
from src.agents.investigation_scope import (
    scope_metadata,
    tenant_artifact_path,
    validate_investigation_scope,
)


def dashboard_paths(
    snapshot,
    audit,
    *,
    execution_mode="legacy",
    tenant_context: TenantContext | None = None,
):
    context = validate_investigation_scope(
        execution_mode, tenant_context
    )

    if context is None:
        return Path(snapshot), Path(audit)

    return (
        tenant_artifact_path(snapshot, context),
        tenant_artifact_path(audit, context),
    )


def _require_labels(record, expected):

    if not isinstance(record, dict):
        raise ValueError("Invalid snapshot record")

    if any(
        record.get(key) != value
        for key, value in expected.items()
    ):
        raise ValueError("Snapshot scope mismatch")


def _walk_labels(value, expected):
    """Reject conflicting ownership anywhere in displayed JSON."""

    if isinstance(value, dict):

        if expected is None:
            if (
                "tenant_id" in value
                or value.get("execution_mode") == "tenant"
                or value.get("synthetic_dataset") == "tenant"
            ):
                raise ValueError("Tenant snapshot in legacy view")

        else:
            for key, wanted in expected.items():
                if key in value and value[key] != wanted:
                    raise ValueError("Snapshot scope mismatch")

            if (
                "execution_mode" in value
                and value["execution_mode"] != "tenant"
            ):
                raise ValueError("Snapshot execution mode mismatch")

        for child in value.values():
            _walk_labels(child, expected)

    elif isinstance(value, list):
        for child in value:
            _walk_labels(child, expected)


def _validate_execution(execution, expected):

    if execution is None:
        return

    if not isinstance(execution, dict):
        raise ValueError("Invalid tool execution")

    result = execution.get("result")

    _require_labels(result, expected)

    events = result.get("matching_events")
    count = result.get("event_count")

    if (
        not isinstance(events, list)
        or type(count) is not int
        or count != len(events)
    ):
        raise ValueError("Invalid snapshot evidence")

    for event in events:
        _require_labels(event, expected)


def validate_snapshot_scope(
    results,
    *,
    execution_mode="legacy",
    tenant_context: TenantContext | None = None,
):
    """Validate the complete selected snapshot before rendering."""

    context = validate_investigation_scope(
        execution_mode, tenant_context
    )

    if not isinstance(results, dict):
        raise ValueError("Invalid SOC snapshot")

    expected = (
        scope_metadata(context)
        if context is not None
        else None
    )

    _walk_labels(results, expected)

    if context is None:
        return results

    _require_labels(
        results.get("source_metadata"),
        {
            **expected,
            "mode": "synthetic",
            "synthetic_dataset": "tenant",
            "execution_mode": "tenant",
        },
    )

    for key in ("alerts", "investigations"):

        if not isinstance(results.get(key), list):
            raise ValueError("Invalid tenant snapshot collection")

        for item in results[key]:
            _require_labels(item, expected)

    for investigation in results["investigations"]:

        _validate_execution(
            investigation.get("tool_execution"),
            expected,
        )

        state = investigation.get("investigation_state")

        if state is not None:

            _require_labels(
                state,
                {**expected, "execution_mode": "tenant"},
            )

            _require_labels(
                state.get("alert"), expected
            )

            executions = state.get("tool_executions")

            if not isinstance(executions, list):
                raise ValueError("Invalid state tool executions")

            for execution in executions:
                _validate_execution(execution, expected)

    return results
