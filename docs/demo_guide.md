# SentinelAI - Demonstration Guide

[Return to project overview](../README.md)

## 1. Project Introduction

SentinelAI is a local-first AI cloud security operations research
prototype. It demonstrates how deterministic application security
controls can govern AI-assisted investigations through MCP.

The LLM recommends actions, but the application independently
authorizes tool execution and evidence access.

## 2. Local Setup

Prerequisites:

- Python 3.13.
- Ollama with the qwen3:4b model.
- Git.
- A local synthetic development environment.

From the repository root on Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip check
ollama list
```

If qwen3:4b is not installed:

```powershell
ollama pull qwen3:4b
```

An existing configured virtual environment can be reused.
Ensure Ollama is running before starting investigations.

## 3. Verify the Regression Suite

```powershell
$env:SENTINELAI_LLM_PROVIDER = "ollama"
$env:SENTINELAI_EXECUTION_MODE = "legacy"
$env:SENTINELAI_DATA_SOURCE = "synthetic"
$env:SENTINELAI_SYNTHETIC_DATASET = "baseline"
$env:SENTINELAI_BEDROCK_ENABLED = "false"
$env:AWS_EC2_METADATA_DISABLED = "true"

Remove-Item Env:SENTINELAI_TENANT_ID -ErrorAction SilentlyContinue

python -m pytest -q
```

The verified Day 25 baseline contains 779 passing tests.

## 4. Demonstrate SOC Operations

Configure the advanced synthetic dataset:

```powershell
$env:SENTINELAI_LLM_PROVIDER = "ollama"
$env:SENTINELAI_EXECUTION_MODE = "legacy"
$env:SENTINELAI_DATA_SOURCE = "synthetic"
$env:SENTINELAI_SYNTHETIC_DATASET = "advanced"
$env:SENTINELAI_BEDROCK_ENABLED = "false"

Remove-Item Env:SENTINELAI_TENANT_ID -ErrorAction SilentlyContinue

python -m src.main

if ($LASTEXITCODE -ne 0) {
    throw "SOC pipeline failed."
}

python -m streamlit run dashboard/app.py --server.address 127.0.0.1
```

Explain:

- Deterministic authentication and IAM detection.
- Supported alerts entering controlled investigation.
- Unsupported findings routed to manual review.
- Read-only dashboard visualization.
- MCP execution and audit evidence.

Verify the displayed run ID and timestamp before presenting the
snapshot as a newly executed demonstration. Historical metrics
are reference results, not guarantees of every new run.

## 5. Demonstrate Tenant Isolation

Stop the current Streamlit process using Ctrl+C before
changing execution scope.

### Tenant A

```powershell
$env:SENTINELAI_LLM_PROVIDER = "ollama"
$env:SENTINELAI_EXECUTION_MODE = "tenant"
$env:SENTINELAI_TENANT_ID = "tenant-a"
$env:SENTINELAI_DATA_SOURCE = "synthetic"
$env:SENTINELAI_SYNTHETIC_DATASET = "baseline"
$env:SENTINELAI_BEDROCK_ENABLED = "false"

python -m src.main

if ($LASTEXITCODE -ne 0) {
    throw "Tenant A investigation failed."
}

python -m streamlit run dashboard/app.py --server.address 127.0.0.1
```

Show the authorized tenant and account in the dashboard sidebar.

### Tenant B

Stop Streamlit using Ctrl+C, then run:

```powershell
$env:SENTINELAI_TENANT_ID = "tenant-b"

python -m src.main

if ($LASTEXITCODE -ne 0) {
    throw "Tenant B investigation failed."
}

python -m streamlit run dashboard/app.py --server.address 127.0.0.1
```

Explain that each tenant receives separately scoped evidence,
snapshots and audit records.

The trusted local operator selects the scope. A model recommendation
cannot establish or expand tenant authorization.

### Restore Legacy Mode

Stop Streamlit using Ctrl+C.

```powershell
$env:SENTINELAI_EXECUTION_MODE = "legacy"
$env:SENTINELAI_SYNTHETIC_DATASET = "advanced"

Remove-Item Env:SENTINELAI_TENANT_ID -ErrorAction SilentlyContinue

python -m src.main

if ($LASTEXITCODE -ne 0) {
    throw "Legacy investigation failed."
}

python -m streamlit run dashboard/app.py --server.address 127.0.0.1
```

## 6. Demonstrate AI Security and DevSecOps

Use the saved synthetic adversarial evaluation to explain:

- 20 application-selection attacks blocked.
- Five clean controls passed.
- All 25 model recommendations required correction.
- The evaluation did not execute MCP tools.

Show selected security regression tests:

```powershell
python -m pytest tests/test_agent_tenant_isolation.py tests/test_mcp_tenant_adversarial.py tests/test_ci_security.py -q
```

Open the verified GitHub Actions run and explain that the Windows,
Ubuntu and secret detection jobs passed. The dependency gate
remains unsuccessful because of a documented Pillow vulnerability.

[Verified CI run](https://github.com/Nj2310/sentinelai-agentic-cloud-soc/actions/runs/52430461639)

## 7. Suggested Interview Walkthrough

| Time | Topic |
|---|---|
| First minute | Project purpose and security problem |
| Minutes 2-3 | Architecture and SOC investigation |
| Minutes 4-5 | MCP authorization and tenant isolation |
| Minute 6 | Adversarial evaluation and CI results |
| Minute 7 | Known limitations and future improvements |

Use the [portfolio showcase](portfolio.md) as an offline
demonstration fallback when local execution is unavailable.

## 8. Interview Discussion Points

### Why use deterministic authorization?

Language-model recommendations are untrusted input. The application
must validate approved tools, arguments and evidence scope before
allowing execution.

### Why use MCP?

MCP establishes a controlled protocol boundary for tools.
SentinelAI adds independent client and server validation rather than
assuming that the protocol itself provides complete security.

### How does SentinelAI prevent cross-tenant evidence access?

Tenant scope comes from trusted operator configuration. Registered
datasets, account ownership, MCP execution scope, response validation
and dashboard artifact checks enforce application-level isolation.

### Why is the CI workflow red?

The dependency audit detected an unresolved Pillow vulnerability.
The security gate was deliberately kept enabled rather than
suppressing the finding to obtain a passing badge.

## 9. Current Limitations

This is a synthetic cybersecurity research prototype.

Do not demonstrate with real customer evidence or live cloud
credentials. Live AWS authorization and cloud model calls remain
unverified. Production authentication, infrastructure isolation and
immutable audit storage are future work.

See the [system architecture](architecture.md) and
[development log](development_log.md) for technical details.
