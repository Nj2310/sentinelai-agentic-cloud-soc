# SentinelAI - Agentic AI Cloud Security Operations Platform

**A local-first AI cybersecurity research project for secure,
controlled and auditable cloud security investigations.**

![Python](https://img.shields.io/badge/Python-3.13-blue)
![Tests](https://img.shields.io/badge/Tests-779%20Local%20Passing-brightgreen)
[![Security CI](https://github.com/Nj2310/sentinelai-agentic-cloud-soc/actions/workflows/security-ci.yml/badge.svg?branch=main)](https://github.com/Nj2310/sentinelai-agentic-cloud-soc/actions/workflows/security-ci.yml)
![MCP](https://img.shields.io/badge/Protocol-MCP-purple)

## Project Overview

SentinelAI explores how AI agents can support security operations
without granting language models unrestricted access to security
tools, cloud resources or sensitive evidence.

The platform combines deterministic threat detection, AI-assisted
investigation, application-level authorization, secure Model Context
Protocol (MCP) integration, audit logging and security evaluation.

**Core principle: The LLM recommends. Deterministic controls authorize.**

## Key Capabilities

| Capability | Implementation |
|---|---|
| Threat detection | Authentication brute-force and AWS IAM security detection |
| AI-assisted investigation | Controlled investigation and tool selection |
| Secure MCP integration | Independently validated read-only tool execution |
| AI security evaluation | Prompt-injection and adversarial regression testing |
| Tenant isolation | Synthetic tenant-scoped evidence, snapshots and audit history |
| Multi-provider AI | Ollama Qwen3, optional Claude and Amazon Bedrock |
| Cloud security | Optional AWS CloudTrail ingestion and proposed least-privilege IAM policies |
| Auditability | Persistent structured investigation records |
| SOC dashboard | Security operations, IAM analytics and security evaluation |
| DevSecOps | Cross-platform regression testing, dependency auditing and secret detection |

## Architecture Overview

Security evidence is normalized and evaluated by deterministic
detection rules. Supported alerts enter a governed AI investigation
workflow, where proposed actions are independently validated before
approved MCP tools retrieve evidence.

Unsupported investigations are routed to manual review.
Investigation results and audit records are presented through a
read-only dashboard.

Tenant context is established through trusted local application
configuration rather than model-generated instructions.

See the [system architecture](docs/architecture.md) for detailed
component relationships and security boundaries.

## Security Design

- Approved tool registries and argument-level validation.
- Independent MCP client and server authorization.
- Tenant-scoped evidence retrieval and response validation.
- Execution limits, timeouts and fail-closed behavior.
- Restricted authorization for optional cloud model analysis.
- Persistent structured security decisions and audit records.
- Proposed least-privilege AWS IAM configuration.
- Automated regression, vulnerability and secret scanning.

## Verified Results

| Metric | Observed result |
|---|---|
| Local automated regression suite | 779 passing tests |
| GitHub Actions regression jobs | Windows and Ubuntu passed |
| Secret detection | No findings in verified scans |
| Dependency audit | One unresolved Pillow vulnerability |
| Synthetic adversarial evaluation | 20/20 attacks blocked at the application-selection boundary |
| Clean evaluation controls | 5/5 passed |

The adversarial evaluation measures application-validated tool
selection, not raw-model resistance. All 25 model recommendations
required correction in that evaluation.

The dependency audit remains enabled and reports
CVE-2026-137940 in Pillow 13.0.0.

See the [verified CI run](https://github.com/Nj2310/sentinelai-agentic-cloud-soc/actions/runs/52430461639).

## SOC Dashboard

![SentinelAI SOC Operations](docs/images/sentinelai-day21-soc.png)

The dashboard displays saved synthetic security evidence.
It is not a live production monitoring system.

See the [portfolio showcase](docs/portfolio.md) for additional
dashboard, tenant isolation, audit and CI evidence.

## Technology Stack

| Area | Technologies |
|---|---|
| Programming and testing | Python, pytest |
| AI providers | Ollama, Qwen3, Anthropic Claude, Amazon Bedrock |
| Cloud integration | AWS CloudTrail, Boto3, IAM |
| Agent tooling | Model Context Protocol (MCP) |
| Visualization | Streamlit |
| Security automation | GitHub Actions, pip-audit, Gitleaks |

## Documentation

| Document | Purpose |
|---|---|
| [Development log](docs/development_log.md) | Detailed implementation history and engineering decisions |
| [System architecture](docs/architecture.md) | Components, data flows and trust boundaries |
| [Demonstration guide](docs/demo_guide.md) | Local setup and project walkthrough |
| [Portfolio showcase](docs/portfolio.md) | Screenshots and verified project evidence |
| [Threat model](docs/security/threat_model.md) | STRIDE threats and security considerations |
| [IAM security design](docs/security/iam_security_design.md) | Proposed AWS permissions and boundaries |
| [Tenant isolation](docs/security/tenant_isolation.md) | Application-level tenant authorization |
| [Bedrock provider](docs/security/bedrock_provider.md) | Cloud model integration and evidence authorization |
| [CI security](docs/security/ci_security.md) | Automated security checks and outstanding findings |

## Scope and Limitations

SentinelAI is an educational cybersecurity research and portfolio
prototype, not a production SOC platform.

- Demonstrated security events use synthetic data.
- Live AWS authorization and cloud provider execution remain unverified.
- Production authentication and infrastructure-enforced tenant
  isolation are not implemented.
- Local audit files are not tamper-proof.
- The project does not perform autonomous remediation.
- The dependency vulnerability requires remediation before production use.

## Author

**Nitika Jangra**

M.S. Information Technology - Cybersecurity Concentration

The University of Texas at San Antonio

[GitHub](https://github.com/Nj2310)
