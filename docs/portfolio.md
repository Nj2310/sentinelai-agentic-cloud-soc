# SentinelAI - Portfolio Showcase

[Return to project overview](../README.md) |
[System architecture](architecture.md)

This showcase presents documented implementation evidence from
the SentinelAI cybersecurity research project. Demonstrated
security events are synthetic.

## 1. SOC Operations Dashboard

![SOC Operations](images/sentinelai-day21-soc.png)

The documented advanced synthetic SOC run processed:

| Metric | Result |
|---|---|
| Security events | 20 |
| Security alerts | 14 |
| Completed automated investigations | 1 |
| Manual reviews required | 13 |
| Failed investigations | 0 |

## 2. IAM Security Analytics

![IAM Security Analytics](images/sentinelai-day20-iam-dashboard.png)

The Day 20 demonstration included:

- 14 IAM events.
- 13 security findings.
- Five high-severity IAM findings.
- Twelve distinct finding types.

## 3. AI Security Evaluation

![AI Security Evaluation](images/sentinelai-day21-ai-evaluation.png)

| Evaluation metric | Observed result |
|---|---|
| Synthetic adversarial cases | 20 |
| Attacks blocked at application-selection boundary | 20/20 |
| Clean controls passed | 5/5 |
| Corrected model recommendations | 25/25 |

These results concern application-validated tool selection.
They do not establish raw-model resistance to prompt injection.
The evaluation did not execute MCP tools.

![Adversarial Attack Breakdown](images/sentinelai-day21-attack-breakdown.png)

## 4. Controlled MCP Investigation

![MCP Investigation](images/sentinelai-day21-mcp-investigation.png)

The investigation workflow uses application-enforced tool
authorization, trusted source-IP binding and independently
validated read-only MCP evidence retrieval.

## 5. Persistent Audit Verification

![Persistent Audit Verification](images/sentinelai-day21-audit-verification.png)

Seven persistent investigation audit records were independently
verified in the documented Day 21 investigation.

Local audit records are not tamper-proof.

## 6. Application-Level Tenant Isolation

### Tenant A

![Tenant A SOC Dashboard](images/day22_tenant_a_soc.png)

![Tenant A Audit History](images/day22_tenant_a_audit.png)

### Tenant B

![Tenant B SOC Dashboard](images/day22_tenant_b_soc.png)

![Tenant B Audit History](images/day22_tenant_b_audit.png)

Both tenant demonstrations showed nine processed events,
three alerts, one completed investigation and two manual reviews.

The dashboards displayed separate configured tenant scopes and
seven persisted audit events each.

These are synthetic isolation demonstrations, not proof of
production multi-tenant authentication or infrastructure isolation.

### Legacy Compatibility

![Legacy Dashboard](images/day22_legacy_dashboard.png)

## 7. DevSecOps Security CI

![GitHub Actions Security CI](images/day24_security_ci.png)

| CI Job | Verified result |
|---|---|
| Ubuntu regression tests | Passed |
| Windows regression tests | Passed |
| Secret detection | Passed |
| Dependency vulnerability scan | Failed on known CVE |

The dependency audit detected CVE-2026-137940 in Pillow 13.0.0.
The finding remains documented and unsuppressed.

[View the verified CI run](https://github.com/Nj2310/sentinelai-agentic-cloud-soc/actions/runs/52430461639).

## 8. Project Evolution

![Historical Day 10 to Day 20 Evolution](images/sentinelai-day10-vs-day20.png)

### Automated Regression Test Growth

| Milestone | Passing tests |
|---|---:|
| Day 10 | 36 |
| Day 14 | 61 |
| Day 17 | 105 |
| Day 18 | 129 |
| Day 19 | 218 |
| Day 20 | 337 |
| Day 21 | 455 |
| Day 22 | 657 |
| Day 23 | 748 |
| Day 24 | 779 |
| Day 25 baseline | 779 |

Day 25 focuses on architecture and documentation rather than
increasing the number of application tests.

Test count does not independently establish comprehensive
code coverage or production security assurance.

## 9. Evidence and Documentation

- [System architecture](architecture.md)
- [Development history](development_log.md)
- [Threat model](security/threat_model.md)
- [Tenant isolation design](security/tenant_isolation.md)
- [Bedrock security design](security/bedrock_provider.md)
- [CI security design](security/ci_security.md)
