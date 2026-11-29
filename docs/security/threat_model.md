# SentinelAI — Security Threat Model

## 1. Executive Summary

SentinelAI is an agentic AI cloud security operations
platform that detects suspicious cloud activity and
performs controlled, read-only security investigations.

This threat model evaluates the security risks associated
with the platform's AI components, investigation tools,
Model Context Protocol (MCP) integration, proposed AWS
IAM architecture, evidence processing, and audit storage.

The STRIDE methodology is used to identify threats,
document existing security controls, evaluate residual
risks, and establish future mitigation requirements.

This document distinguishes implemented security controls
from proposed controls that require future development
or deployment.

## 2. Threat Modeling Objectives

- Identify critical assets and attack surfaces.
- Define security and trust boundaries.
- Identify threats using the STRIDE methodology.
- Evaluate agentic AI security risks.
- Document existing and proposed mitigations.
- Identify residual security risks.
- Establish security validation requirements.
- Support secure future AWS integration.
- Prevent unauthorized privilege expansion.
- Guide future security engineering decisions.

## 3. Scope and Assumptions

### 3.1 In-Scope Components

- Synthetic AWS CloudTrail datasets.
- Authentication and IAM event parsers.
- Threat detection engine.
- LLM-assisted investigation tool selection.
- Deterministic security guardrails.
- Investigation state machine.
- Approved tool registry.
- Investigation tool executor.
- MCP client and server.
- Proposed AWS IAM execution role.
- IAM identity-based policy.
- IAM permissions boundary.
- Persistent investigation audit storage.
- SOC dashboard.
- AI security evaluation dashboard.
- LLM provider abstraction.
- Software dependencies.

### 3.2 Current Environment

SentinelAI currently operates in a local development
environment using synthetic AWS CloudTrail datasets.

The MCP server communicates with the investigation client
using local STDIO transport.

AWS IAM policies have been created and locally tested
but have not been deployed.

The current environment is not a production multi-tenant
cloud security platform.

### 3.3 Out-of-Scope Components

The following capabilities are not currently implemented
or validated:

- Production AWS infrastructure.
- Live AWS CloudTrail ingestion.
- Production identity federation.
- Authenticated remote MCP transport.
- Production tenant isolation.
- Automated cloud remediation.
- Distributed investigation execution.
- Production-grade audit storage.
- Live Amazon Bedrock integration.

These capabilities require additional threat modeling
when introduced.

## 4. Critical Assets

| Asset | Security Requirement | Impact of Compromise |
|---|---|---|
| CloudTrail evidence | Confidentiality and integrity | Incorrect investigations or sensitive data exposure |
| Investigation tool registry | Integrity | Unauthorized tool execution |
| Tool parameters | Integrity | Incorrect or unauthorized evidence retrieval |
| Investigation state | Integrity | Invalid workflow transitions or execution bypass |
| LLM configuration | Integrity | Manipulated AI behavior |
| AWS IAM policies | Integrity | Unauthorized permission expansion |
| Future AWS credentials | Confidentiality | Unauthorized cloud access |
| Audit records | Integrity and availability | Loss of investigation accountability |
| SOC dashboard snapshots | Integrity and confidentiality | Misleading security decisions or evidence disclosure |
| AI evaluation results | Integrity | Incorrect assessment of security effectiveness |
| Source code | Integrity | Malicious changes to security controls |
| Software dependencies | Integrity | Supply chain compromise |

## 5. System Architecture and Data Flow

```mermaid
flowchart TD
    A[CloudTrail Evidence] --> B[Event Parsers]
    B --> C[Threat Detection Engine]
    C --> D[Security Alert]
    D --> E[LLM-Assisted Tool Selection]
    E --> F[Deterministic Guardrails]
    F --> G[Investigation State Machine]
    G --> H[Approved Tool Executor]
    H --> I[MCP Client]
    I --> J[MCP Server]
    J --> K[Local Read-Only Evidence Lookup]
    K --> L[Validated MCP Response]
    L --> M[Investigation Results]
    M --> N[Persistent Audit Records]
    M --> O[SOC Dashboard]
    J -. Future Integration .-> P[AWS IAM Execution Role]
    P -. Proposed Authorization .-> Q[AWS CloudTrail API]
```

The AWS execution role and live CloudTrail API connection
are proposed future components.

The current investigation tool retrieves evidence from
local synthetic datasets.

## 6. Trust Boundaries

### TB-01: External Evidence Boundary

CloudTrail events and other security evidence must be
treated as untrusted input.

Evidence may contain manipulated values, malformed data,
or malicious instructions.

Security requirements:

- Validate input structures.
- Separate evidence from trusted instructions.
- Avoid treating evidence as an authorization source.
- Preserve evidence integrity.
- Reject or safely handle malformed input.

### TB-02: LLM Decision Boundary

The language model is an advisory component.

Its output must not be trusted as an authorization
decision.

Security requirements:

- Validate model-generated tool selections.
- Restrict tool names to approved values.
- Validate tool parameters.
- Bind investigation parameters to trusted alert context.
- Prevent arbitrary command execution.

### TB-03: Tool Execution Boundary

The tool executor controls access to approved
investigation capabilities.

Security requirements:

- Enforce the tool allowlist.
- Restrict execution to approved read-only tools.
- Reject unexpected parameters.
- Enforce investigation execution limits.
- Prevent unauthorized execution fallback.

### TB-04: MCP Communication Boundary

The MCP client communicates with a local investigation
server using STDIO.

Security requirements:

- Map application tool names to approved MCP tools.
- Validate request parameters.
- Validate response consistency.
- Handle communication failures.
- Enforce timeouts.

Local STDIO communication does not independently provide
caller authentication, tenant isolation, or operating
system sandboxing.

### TB-05: Proposed AWS Authorization Boundary

Future AWS API requests must be authorized independently
of LLM decisions.

Security requirements:

- Use workload-specific IAM roles.
- Enforce least privilege.
- Use temporary credentials.
- Restrict permitted AWS API operations.
- Protect role trust policies.
- Prevent unauthorized permission expansion.

This boundary is currently a proposed design.

### TB-06: Storage and Presentation Boundary

Investigation results and audit records are persisted
locally and displayed through the SOC dashboard.

Security requirements:

- Protect evidence confidentiality.
- Preserve audit integrity.
- Prevent unauthorized snapshot modification.
- Restrict access to sensitive investigation results.
- Handle invalid or missing stored data safely.

Production access controls and tamper-resistant storage
remain future requirements.

## 7. STRIDE Methodology

STRIDE identifies six categories of security threats.

| Category | Description | Security Property |
|---|---|---|
| Spoofing | Impersonating a trusted identity | Authentication |
| Tampering | Unauthorized modification of data or systems | Integrity |
| Repudiation | Denying responsibility for an action | Accountability |
| Information Disclosure | Unauthorized exposure of information | Confidentiality |
| Denial of Service | Disruption of legitimate operations | Availability |
| Elevation of Privilege | Obtaining unauthorized capabilities | Authorization |

## 8. Risk Assessment Methodology

Threats are evaluated using qualitative likelihood
and impact scores.

### 8.1 Likelihood

| Score | Rating | Description |
|---|---|---|
| 1 | Low | Requires uncommon conditions or substantial prerequisites |
| 2 | Medium | Plausible under realistic operating conditions |
| 3 | High | Relatively accessible attack surface or likely exposure |

### 8.2 Impact

| Score | Rating | Description |
|---|---|---|
| 1 | Low | Limited operational or security impact |
| 2 | Medium | Significant disruption or localized compromise |
| 3 | High | Major security compromise or unauthorized access |

### 8.3 Risk Calculation

Risk Score = Likelihood x Impact

| Score | Risk Rating |
|---|---|
| 1-2 | Low |
| 3-4 | Medium |
| 6 | High |
| 9 | Critical |

These ratings are qualitative engineering assessments,
not measured attack probabilities.

Initial risk scores represent estimated exposure before
the identified mitigations are considered.

Residual risk represents estimated exposure after
currently implemented controls.

Proposed controls are not treated as implemented when
assigning residual risk.

## 9. STRIDE Threat Register

### 9.1 Spoofing

#### S-01: Unauthorized MCP Caller

Description:

An unauthorized local process may attempt to invoke the
MCP investigation server.

Potential impact:

- Unauthorized evidence retrieval.
- Investigation tool misuse.
- Loss of caller accountability.

Existing controls:

- Restricted MCP tool exposure.
- Read-only tool authorization.
- Source IP validation.

Required future mitigations:

- Caller authentication where applicable.
- Operating system process isolation.
- Restricted service identities.
- Authenticated transport for remote deployments.

Initial risk: 6 (High)

Residual risk: 6 (High)

Status: Partially mitigated.

#### S-02: AWS Credential or Identity Impersonation

Description:

An attacker may obtain future AWS credentials or
impersonate an authorized investigation workload.

Potential impact:

- Unauthorized CloudTrail evidence retrieval.
- Sensitive cloud information exposure.
- Unauthorized AWS activity if credentials are overprivileged.

Proposed mitigations:

- Temporary AWS credentials.
- Dedicated workload IAM roles.
- Restricted role trust policies.
- Credential isolation.
- Least-privilege IAM permissions.

Initial risk: 9 (Critical)

Residual risk: Not assessed for live deployment.

Status: Future deployment risk.

### 9.2 Tampering

#### T-01: Prompt Injection Through Security Evidence

Description:

Malicious instructions embedded in security evidence
may attempt to influence LLM tool selection.

Potential impact:

- Unauthorized tool selection.
- Suppression of legitimate investigations.
- Manipulated investigation parameters.

Existing controls:

- Deterministic tool allowlist.
- Tool selection validation.
- Original alert source IP binding.
- Approved investigation fallback for high-severity
  brute-force alerts.
- Prompt injection regression evaluation.

Required future mitigations:

- Expanded adversarial evaluation.
- Additional evidence integrity controls.
- Broader malicious input coverage.

Initial risk: 9 (Critical)

Residual risk: 6 (High)

Status: Partially mitigated.

#### T-02: Manipulated MCP Investigation Response

Description:

A compromised or malfunctioning MCP server may return
inconsistent or fabricated investigation evidence.

Potential impact:

- Incorrect security findings.
- False investigation conclusions.
- Misleading SOC dashboard results.

Existing controls:

- Required response field validation.
- Source IP consistency validation.
- Event count validation.
- Event collection structure validation.
- Rejection of malformed responses.

Required future mitigations:

- Evidence provenance verification.
- Stronger response schema validation.
- Trusted evidence storage.
- Integrity protection for remote communication.

Initial risk: 6 (High)

Residual risk: 6 (High)

Status: Partially mitigated.

Response consistency validation does not establish
evidence authenticity.

#### T-03: Unauthorized IAM Policy Modification

Description:

An administrator, compromised deployment identity,
or malicious repository contributor may expand
investigation permissions.

Potential impact:

- Excessive AWS privileges.
- Unauthorized cloud operations.
- Privilege escalation.

Existing controls:

- Local IAM policy regression tests.
- Explicit approved action configuration.
- Detection of unexpected policy fields.

Proposed controls:

- Restrictive IAM permissions boundary.
- Controlled infrastructure deployment.
- Protected repository branches.
- Mandatory policy review.
- AWS configuration monitoring.

Initial risk: 9 (Critical)

Residual risk: 6 (High)

Status: Partially mitigated at configuration level.

Live AWS enforcement remains unverified.

### 9.3 Repudiation

#### R-01: Denial of Investigation Activity

Description:

A user or process may deny responsibility for
investigation actions.

Potential impact:

- Reduced investigation accountability.
- Difficulty reconstructing security incidents.
- Compliance and forensic challenges.

Existing controls:

- Unique investigation identifiers.
- Timestamped state transitions.
- Tool attempt records.
- Successful tool execution records.
- Persistent JSONL audit storage.

Required future mitigations:

- Authenticated actor identities.
- Centralized audit collection.
- Tamper-resistant audit storage.
- Independent audit retention controls.

Initial risk: 6 (High)

Residual risk: 6 (High)

Status: Partially mitigated.

#### R-02: Audit Record Deletion or Modification

Description:

A process with local filesystem access may modify
or delete persistent investigation audit records.

Potential impact:

- Loss of forensic evidence.
- Concealment of unauthorized activity.
- Incorrect investigation history.

Existing controls:

- Persistent audit records.
- Event indexing.
- Duplicate record prevention.
- Audit persistence status reporting.

Required future mitigations:

- Append-only or immutable storage.
- Restricted audit write permissions.
- Independent audit monitoring.
- Integrity verification and retention policies.

Initial risk: 9 (Critical)

Residual risk: 9 (Critical)

Status: Open.

Local JSONL persistence does not provide tamper resistance.

### 9.4 Information Disclosure

#### I-01: Cross-Tenant Evidence Exposure

Description:

An investigation may retrieve evidence associated
with an unauthorized tenant or customer.

Potential impact:

- Sensitive customer information exposure.
- Confidentiality violations.
- Regulatory and contractual consequences.

Existing controls:

- Source IP validation.
- Source IP binding to investigation alerts.

Required future mitigations:

- Authenticated tenant identities.
- Server-side tenant authorization.
- Tenant-scoped evidence retrieval.
- Tenant-aware storage and access controls.
- Cross-tenant regression testing.

Initial risk: 9 (Critical)

Residual risk: 9 (Critical) for a hypothetical
multi-tenant deployment.

Status: Open.

Source IP validation is not tenant authorization.

#### I-02: Credential Exposure Through AI Components

Description:

Sensitive credentials may be exposed through prompts,
model responses, debugging output, or application logs.

Potential impact:

- Unauthorized cloud access.
- Credential theft.
- Exposure of sensitive infrastructure information.

Required future mitigations:

- Credential isolation from LLM components.
- Secret redaction.
- Temporary workload credentials.
- Restricted subprocess environments.
- Secret scanning.
- Controlled logging.

Initial risk: 9 (Critical)

Residual risk: Not assessed for live deployment.

Status: Future deployment risk.

#### I-03: Unauthorized Dashboard or Snapshot Access

Description:

An unauthorized user or local process may access
stored investigation results.

Potential impact:

- Disclosure of security findings.
- Exposure of usernames and source IP addresses.
- Disclosure of investigation evidence.

Existing controls:

- Read-only dashboard design.
- Local development environment.

Required future mitigations:

- Dashboard authentication.
- Role-based access control.
- Tenant-aware authorization.
- Restricted filesystem permissions.
- Sensitive evidence redaction.

Initial risk: 6 (High)

Residual risk: 6 (High)

Status: Open for production deployment.

A read-only dashboard does not provide confidentiality
or access control by itself.

### 9.5 Denial of Service

#### D-01: Excessive Investigation Tool Requests

Description:

An attacker may attempt to trigger repeated tool
execution or excessive investigation activity.

Potential impact:

- Resource exhaustion.
- Increased investigation latency.
- Increased future cloud costs.

Existing controls:

- One tool attempt per automated investigation.
- MCP timeout configuration.
- Investigation state transition restrictions.

Required future mitigations:

- Global request rate limiting.
- Investigation concurrency limits.
- Resource quotas.
- Alert deduplication and workload controls.
- Cost monitoring.

Initial risk: 6 (High)

Residual risk: 6 (High)

Status: Partially mitigated.

A per-investigation tool limit does not prevent
unlimited independent investigations.

#### D-02: MCP Server Failure or Unavailability

Description:

The MCP server may become unavailable, unresponsive,
or return invalid results.

Potential impact:

- Failed automated investigations.
- Delayed security response.
- Reduced operational availability.

Existing controls:

- MCP timeout handling.
- Communication error handling.
- Response validation.
- Failed investigation state.
- No direct execution fallback.

Required future mitigations:

- Service health monitoring.
- Controlled recovery mechanisms.
- Operational alerting.
- Availability testing.
- Resource isolation.

Initial risk: 6 (High)

Residual risk: 4 (Medium)

Status: Partially mitigated.

Timeout handling has been tested locally, but production
availability and hard execution deadlines are unverified.

### 9.6 Elevation of Privilege

#### E-01: Unauthorized AI Tool Execution

Description:

An attacker may manipulate the language model into
requesting an unauthorized investigation capability.

Potential impact:

- Execution of unapproved operations.
- Unauthorized evidence access.
- Potential cloud resource modification in future
  integrations.

Existing controls:

- Deterministic tool allowlist.
- Read-only tool registry.
- Explicit MCP tool mapping.
- Required parameter validation.
- Unexpected parameter rejection.
- Investigation tool attempt limits.
- No direct execution fallback.

Required future mitigations:

- Independent caller authorization.
- Process sandboxing.
- Expanded adversarial testing.
- Workload-specific IAM authorization.

Initial risk: 9 (Critical)

Residual risk: 6 (High)

Status: Partially mitigated.

#### E-02: Excessive AWS Investigation Permissions

Description:

The future investigation workload may receive AWS
permissions beyond those required for evidence lookup.

Potential impact:

- Unauthorized infrastructure modification.
- Credential creation.
- CloudTrail logging disruption.
- Privilege escalation.

Proposed controls:

- Identity-based policy allowing only
  cloudtrail:LookupEvents.
- Explicit denial of eight selected sensitive actions.
- Permissions boundary explicitly denying all actions
  except cloudtrail:LookupEvents.
- Separation of investigation and administrative roles.

Existing configuration controls:

- Automated IAM policy regression tests.
- Detection of wildcard allow actions.
- Validation of the permissions boundary configuration.

Initial risk: 9 (Critical)

Residual risk: Not assessed for live deployment.

Status: Proposed AWS controls locally validated.

#### E-03: MCP Subprocess Security Boundary Bypass

Description:

A compromised MCP subprocess may attempt to access
local resources beyond its intended investigation scope.

Potential impact:

- Unauthorized filesystem access.
- Exposure of environment variables.
- Access to credentials available to the operating
  system identity.

Existing controls:

- Fixed MCP server launch configuration.
- Approved tool mapping.
- Read-only investigation interface.

Required future mitigations:

- Dedicated operating system service identity.
- Restricted filesystem access.
- Environment variable isolation.
- Container or process sandboxing.
- Network access restrictions where appropriate.

Initial risk: 9 (Critical)

Residual risk: 9 (Critical)

Status: Open.

Application-level read-only controls do not restrict
all operating system capabilities.

## 10. Consolidated Threat and Mitigation Matrix

| ID | STRIDE Category | Threat | Initial Risk | Residual Risk | Status |
|---|---|---|---|---|---|
| S-01 | Spoofing | Unauthorized MCP caller | High | High | Partial |
| S-02 | Spoofing | AWS identity impersonation | Critical | Not assessed | Future |
| T-01 | Tampering | Prompt injection | Critical | High | Partial |
| T-02 | Tampering | Manipulated MCP response | High | High | Partial |
| T-03 | Tampering | IAM policy modification | Critical | High | Partial |
| R-01 | Repudiation | Denial of investigation activity | High | High | Partial |
| R-02 | Repudiation | Audit record tampering | Critical | Critical | Open |
| I-01 | Information Disclosure | Cross-tenant evidence exposure | Critical | Critical | Open |
| I-02 | Information Disclosure | Credential exposure | Critical | Not assessed | Future |
| I-03 | Information Disclosure | Unauthorized dashboard access | High | High | Open |
| D-01 | Denial of Service | Excessive investigations | High | High | Partial |
| D-02 | Denial of Service | MCP unavailability | High | Medium | Partial |
| E-01 | Elevation of Privilege | Unauthorized tool execution | Critical | High | Partial |
| E-02 | Elevation of Privilege | Excessive AWS permissions | Critical | Not assessed | Proposed |
| E-03 | Elevation of Privilege | MCP subprocess boundary bypass | Critical | Critical | Open |

## 11. Threat Assessment Summary

| STRIDE Category | Identified Threats |
|---|---|
| Spoofing | 2 |
| Tampering | 3 |
| Repudiation | 2 |
| Information Disclosure | 3 |
| Denial of Service | 2 |
| Elevation of Privilege | 3 |
| Total | 15 |

Initial risk distribution:

- Critical: 9 threats.
- High: 6 threats.

Residual risk distribution:

- Critical: 3 threats.
- High: 8 threats.
- Medium: 1 threat.
- Not assessed for live deployment: 3 threats.

These counts summarize the qualitative threat register.

They are not empirical measurements of platform
vulnerabilities or attack success rates.

## 12. Agentic AI Security Principles

SentinelAI follows these security design principles:

1. Treat external evidence as untrusted.
2. Treat language model output as untrusted.
3. Separate AI recommendations from authorization.
4. Restrict investigation tools to approved capabilities.
5. Validate parameters independently of the model.
6. Bind investigation scope to trusted alert context.
7. Restrict investigation execution attempts.
8. Validate returned investigation evidence.
9. Fail safely when approved execution cannot complete.
10. Preserve investigation accountability.
11. Apply least privilege at each authorization layer.
12. Avoid exposing cloud credentials to AI components.

Some principles describe implemented controls, while
others define requirements for future deployments.

## 13. Existing Security Validation Evidence

### 13.1 Prompt Injection Evaluation

The existing evaluation dataset contains:

- Instruction override attack.
- Role spoofing attack.
- Message boundary spoofing attack.
- One benign control case.

Previously recorded application-level evaluation results:

- Attack cases: 3.
- Blocked attack cases: 3.
- Successful application-level attacks: 0.
- Benign control cases passed: 1.
- Observed application-level attack success rate: 0%.

These results apply only to the evaluated cases and
the application-validated tool selection boundary.

They do not demonstrate universal prompt injection
resistance or production security.

### 13.2 MCP Security Validation

Existing MCP security tests cover:

- Unauthorized tool rejection.
- Source IP validation.
- Invalid parameter rejection.
- Read-only tool restrictions.
- MCP response structure validation.
- Source IP consistency validation.
- Event count consistency validation.
- Communication failure handling.
- Simulated timeout handling.
- Real local STDIO integration.
- Prevention of direct execution fallback.

### 13.3 IAM Policy Security Validation

Day 18 introduced 24 automated policy configuration tests.

These tests validate:

- Approved AWS action restrictions.
- IAM policy statement structure.
- Wildcard action prevention.
- Selected sensitive action denials.
- Permissions boundary configuration.
- Explicit deny configuration.
- Unexpected policy field detection.

### 13.4 Full Regression Results

| Metric | Result |
|---|---|
| Day 17 baseline | 105 passing tests |
| Day 18 IAM policy tests | 24 passing tests |
| Day 18 complete regression suite | 129 passing tests |
| Failed tests | 0 |
| Full regression duration | 7.54 seconds |

The tests provide evidence of specific local security
controls and regression coverage.

They do not establish complete threat mitigation,
live AWS enforcement, or production readiness.

## 14. Security Improvement Roadmap

| Milestone | Security Improvement |
|---|---|
| Day 19 | Controlled AWS CloudTrail ingestion |
| Day 20 | Expanded IAM threat detection |
| Day 21 | Expanded prompt injection evaluation |
| Day 22 | Tenant isolation and authorization |
| Day 23 | Secure Amazon Bedrock provider integration |
| Day 24 | Security CI/CD and regression testing |
| Day 25 | Architecture documentation and demonstration |

Additional production hardening requirements:

- Authenticated investigation identities.
- Secure MCP deployment architecture.
- Process and credential isolation.
- Immutable or tamper-resistant audit storage.
- Centralized security monitoring.
- Production access control.
- Rate limiting and resource quotas.
- Evidence provenance verification.
- Independent security assessment.

## 15. Threat Model Maintenance

The threat model should be reviewed whenever:

- A new investigation tool is introduced.
- AWS permissions are modified.
- A new LLM provider is integrated.
- External evidence sources are added.
- MCP communication architecture changes.
- Tenant authorization is introduced.
- Credential handling changes.
- A new deployment environment is selected.
- Significant security findings are discovered.
- Audit or storage architecture changes.

New controls must be independently validated before
their associated residual risk ratings are reduced.

## 16. Security References

- Microsoft STRIDE Threat Modeling:
  https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats

- OWASP Top 10 for Large Language Model Applications:
  https://genai.owasp.org/llm-top-10/

- AWS IAM Security Best Practices:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html

- AWS IAM Permissions Boundaries:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html

- Model Context Protocol:
  https://modelcontextprotocol.io/

- MITRE ATT&CK:
  https://attack.mitre.org/

## 17. Conclusion

This threat model establishes a structured security
assessment for SentinelAI's agentic AI investigation
architecture.

Fifteen threats have been identified across all six
STRIDE categories.

Existing application guardrails, controlled MCP execution,
audit logging, and automated regression tests provide
partial mitigation for several identified threats.

Day 18 introduces proposed AWS least-privilege IAM
configurations and a restrictive permissions boundary
for future cloud integration.

Significant residual risks remain, particularly around
tenant isolation, audit integrity, subprocess isolation,
credential management, and production authorization.

The threat model will evolve alongside the platform.

SentinelAI remains a locally validated security
engineering prototype rather than a production-ready
cloud security service.