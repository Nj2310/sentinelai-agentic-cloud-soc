# Tenant Isolation Security Design

## Authorization

Tenant scope is established by trusted local operator configuration.
Model recommendations and alert labels cannot establish authorization.

## Security Controls

- Registered synthetic tenant datasets.
- Tenant and account ownership validation.
- Independent agent and MCP authorization.
- MCP startup scope validation.
- Cross-tenant response rejection.
- Fail-closed execution without legacy fallback.
- Tenant-scoped dashboard snapshots.
- Validated tenant-specific audit histories.

## Runtime Artifacts

- dashboard/tenants/{tenant-id}/soc_results.json
- reports/tenants/{tenant-id}/investigation_audit.jsonl

Generated tenant artifacts are excluded from Git.

## Verification

- 31 agent tenant isolation tests.
- 22 MCP tenant adversarial tests.
- 28 dashboard and audit security tests.
- 657 passing regression tests.
- Both tenant dashboards and legacy compatibility verified.

## Limitations

This is a local synthetic security demonstration, not a production
multi-tenant identity and authorization system.

Local files are not tamper-proof. MCP subprocesses are not OS sandboxes.
Production authentication, infrastructure-enforced isolation, live AWS
tenant authorization and immutable audit storage remain future work.
