# SentinelAI - System Architecture

[Return to project overview](../README.md)

**The LLM recommends. Deterministic controls authorize.**

## 1. Complete System Architecture

```mermaid
flowchart TD
    O["Trusted operator configuration"]
    O --> C["Execution mode and tenant validation"]

    C -->|"Legacy synthetic"| S["Synthetic CloudTrail evidence"]
    C -->|"Tenant synthetic"| T["Registered tenant evidence"]
    C -->|"Explicit AWS mode"| A["Optional AWS ingestion - mock-tested"]

    S --> N["Event parsing and normalization"]
    T --> N
    A --> N

    N --> D["Authentication and IAM threat detection"]
    D --> R{"Investigation routing"}

    R -->|"Supported synthetic alert"| W["Governed agent workflow"]
    R -->|"Unsupported or live AWS alert"| H["Manual review"]

    W --> L["Local Qwen3 recommendation"]
    L --> V["Selection and execution authorization"]
    V --> M["Scoped read-only MCP investigation"]
    M --> E["Validated investigation evidence"]

    E --> J["Persistent investigation audit"]
    E --> P["SOC results and IAM analytics"]
    H --> P
    P --> B["Scope-validated dashboard"]
    J --> B
```

The dashboard consumes saved evidence and does not execute
investigation tools or perform remediation.

## 2. Governed Agent and MCP Execution

```mermaid
sequenceDiagram
    participant W as Agent workflow
    participant S as Tool selector
    participant L as Local Qwen3
    participant X as Tool executor
    participant C as MCP client
    participant M as MCP server
    participant E as Scoped evidence

    W->>S: Request tool selection
    S->>L: Alert and approved tool definitions
    L-->>S: Untrusted JSON recommendation
    S->>S: Validate tool and arguments

    alt Unauthorized selection
        S-->>W: Security denial
    else Valid or corrected selection
        S-->>W: Approved tool and original source IP
        W->>X: Execute authorized request
        X->>X: Independently validate scope
        X->>C: Approved MCP lookup
        C->>M: Start scoped stdio server
        M->>M: Validate request and scope
        M->>E: Read permitted login evidence
        E-->>M: Matching events
        M-->>C: Structured response
        C->>C: Validate response and scope
        C-->>X: Validated evidence
        X-->>W: Investigation result
    end

    Note over W,M: Validation and transport failures fail closed
```

| Boundary | Security control |
|---|---|
| Model output | Untrusted recommendation |
| Tool selection | Allowlist, schema and original alert IP |
| Tool execution | Independent authorization |
| MCP client | Scoped configuration and response validation |
| MCP server | Startup validation and approved read-only tool |
| Evidence | Tenant and account ownership validation |
| Investigation | Bounded execution and persistent audit |

MCP failures do not trigger direct local lookup fallback.

## 3. Synthetic Tenant Isolation

```mermaid
flowchart TD
    O["Trusted operator configuration"]
    O --> V{"Validate execution scope"}

    V -->|"Invalid"| DENY["Deny access"]
    V -->|"Tenant mode"| C["Registered tenant and account context"]
    V -->|"Explicit legacy mode"| LEG["Separate legacy path"]

    C --> A["Agent authorization"]
    A --> M["MCP startup and request validation"]

    M -->|"Tenant A only"| TA["Tenant A evidence"]
    M -->|"Tenant B only"| TB["Tenant B evidence"]

    TA --> VA["Validate tenant A ownership"]
    TB --> VB["Validate tenant B ownership"]

    VA --> PA["Tenant A snapshot and audit"]
    VB --> PB["Tenant B snapshot and audit"]

    PA --> DA["Tenant A dashboard scope"]
    PB --> DB["Tenant B dashboard scope"]

    VA -->|"Mismatch"| DENY
    VB -->|"Mismatch"| DENY
```

| Tenant | Synthetic AWS account |
|---|---|
| tenant-a | 111111111111 |
| tenant-b | 222222222222 |

Tenant authorization is established by trusted configuration,
not alert labels or model instructions.

Separate runtime artifacts:

- dashboard/tenants/{tenant-id}/soc_results.json
- reports/tenants/{tenant-id}/investigation_audit.jsonl

Tenant execution cannot silently fall back to legacy evidence.

See [Tenant Isolation Security Design](security/tenant_isolation.md).

## 4. Local and Cloud LLM Provider Security

```mermaid
flowchart TD
    TS["Tool selection"]
    TS --> Q["Local Ollama Qwen3"]
    Q --> U["Untrusted recommendation"]
    U --> AUTH["Deterministic tool authorization"]

    EV["Optional investigation summary"]
    EV --> PC{"Configured provider"}

    PC -->|"Ollama"| LOCAL["Local summary"]
    PC -->|"Claude or Bedrock"| G["Cloud evidence authorization"]

    G --> CK{"Legacy synthetic scope and permitted metadata"}

    CK -->|"Denied"| ERR["Reject before provider construction"]
    CK -->|"Allowed"| JS["Serialize and revalidate evidence"]

    JS --> F["Provider factory"]
    F --> CL["Claude adapter - mock-tested"]
    F --> BR["Bedrock adapter - mock-tested"]

    BR --> BRC["Approved model, region and runtime controls"]

    CL --> OUT["Text analysis summary"]
    BRC --> OUT
    LOCAL --> OUT
```

Cloud analysis requires:

- Legacy execution mode.
- Explicit synthetic evidence provenance.
- No tenant context or live AWS evidence.
- No restricted metadata or credential-like field names.
- Validation of the serialized evidence snapshot.

Bedrock additionally requires explicit enablement and approved
model and region configuration.

Cloud providers do not select or authorize MCP tools.
Live cloud model invocation remains unverified.
Metadata filtering is not comprehensive data loss prevention.

See [Bedrock Provider Security Design](security/bedrock_provider.md).

## 5. DevSecOps Continuous Integration

```mermaid
flowchart TD
    T["Push, pull request or manual dispatch"]
    T --> G["GitHub Actions security workflow"]

    G --> L["Ubuntu regression tests"]
    G --> W["Windows regression tests"]
    G --> S["Gitleaks history and source scan"]
    G --> D["pip-audit dependency scan"]

    L --> LP["Verified pass"]
    W --> WP["Verified pass"]
    S --> SP["Verified pass"]
    D --> DF["Known Pillow vulnerability detected"]

    LP --> R["Combined workflow result"]
    WP --> R
    SP --> R
    DF --> R

    R --> B["Overall failure - unresolved vulnerability"]
```

Verified workflow run: 52430461639.

Both regression jobs and secret detection passed.
Dependency auditing detected CVE-2026-137940 in Pillow 13.0.0.

Security CI uses SHA-pinned actions, restricted default permissions,
bounded execution and verified Gitleaks binary integrity.

No vulnerability suppression or automated deployment is configured.
Required branch protection has not been verified.

See [CI Security Design](security/ci_security.md).

## 6. Implementation Component Map

| Component | Source |
|---|---|
| Entry point | [main.py](../src/main.py) |
| SOC pipeline | [soc_pipeline.py](../src/soc_pipeline.py) |
| Authentication detection | [detector.py](../src/detector.py) |
| IAM detection | [iam_detector.py](../src/iam_detector.py) |
| AWS ingestion | [cloudtrail_ingestion.py](../src/cloudtrail_ingestion.py) |
| Agent workflow | [agentic_workflow.py](../src/agents/agentic_workflow.py) |
| Tool selection | [tool_selector.py](../src/agents/tool_selector.py) |
| Tool execution | [tool_executor.py](../src/agents/tool_executor.py) |
| MCP client | [mcp_client.py](../src/agents/mcp_client.py) |
| MCP server | [mcp_server.py](../src/agents/mcp_server.py) |
| Tenant authorization | [tenant_context.py](../src/agents/tenant_context.py) |
| Tenant evidence | [tenant_evidence.py](../src/agents/tenant_evidence.py) |
| Audit persistence | [audit_storage.py](../src/agents/audit_storage.py) |
| LLM analysis | [llm_client.py](../src/agents/llm_client.py) |
| Cloud authorization | [analysis_policy.py](../src/agents/providers/analysis_policy.py) |
| Dashboard scope | [dashboard_scope.py](../src/dashboard_scope.py) |
| Dashboard | [app.py](../dashboard/app.py) |
| Security CI | [security-ci.yml](../.github/workflows/security-ci.yml) |

## 7. Security Limitations

This architecture demonstrates application-level security,
not comprehensive production security assurance.

Remaining limitations include:

- Production authentication and infrastructure tenant isolation.
- Immutable audit storage.
- Live AWS and cloud model authorization.
- Comprehensive prompt-injection resistance.
- Complete vulnerability and secret detection.
- Automated remediation and production deployment readiness.

See the [STRIDE threat model](security/threat_model.md)
and [IAM security design](security/iam_security_design.md).
