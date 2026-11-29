# SentinelAI — AWS IAM Security Design

## 1. Overview

SentinelAI is an agentic AI cloud security operations platform
designed to investigate suspicious cloud activity through
controlled, read-only investigation tools.

This document defines the proposed AWS Identity and Access
Management (IAM) security architecture for future CloudTrail
integration.

The primary objective is to ensure that AI-assisted investigations
operate with the minimum AWS permissions necessary to retrieve
security evidence.

## 2. Security Objectives

- Enforce the principle of least privilege.
- Prevent unauthorized AWS resource modification.
- Restrict investigation permissions to approved operations.
- Reduce privilege escalation opportunities.
- Protect CloudTrail logging infrastructure.
- Separate AI decision-making from AWS authorization.
- Support defense in depth.
- Maintain investigation accountability.
- Prevent accidental expansion of investigation permissions.

## 3. Current Implementation Status

SentinelAI currently operates using synthetic AWS CloudTrail
datasets and a local MCP server communicating over STDIO.

The IAM policies introduced during Day 18 are proposed
infrastructure security configurations.

They have been validated through local automated tests but
have not been deployed to an AWS account.

No live AWS authorization enforcement is claimed.

## 4. Proposed Security Architecture

```mermaid
flowchart TD
    A[Untrusted CloudTrail Evidence] --> B[Threat Detection]
    B --> C[LLM-Assisted Tool Selection]
    C --> D[Deterministic Security Guardrails]
    D --> E[Approved Tool Executor]
    E --> F[Secure MCP Client]
    F --> G[MCP Investigation Server]
    G --> H[Proposed AWS IAM Execution Role]
    H --> I[Identity-Based Policy]
    H --> J[Permissions Boundary]
    I --> K[Effective AWS Authorization]
    J --> K
    K --> L[CloudTrail LookupEvents]
    L --> M[Validated Investigation Evidence]
    M --> N[SOC Dashboard and Audit Trail]
```

The AWS execution role and live CloudTrail connection are
proposed components, not currently deployed infrastructure.

## 5. IAM Identity-Based Policy

Policy location:

`infrastructure/iam/cloudtrail_read_only_policy.json`

The identity-based policy grants one AWS API permission:

- cloudtrail:LookupEvents

This permission supports retrieval of CloudTrail event history
for security investigations.

### 5.1 Explicitly Denied Actions

| AWS Action | Security Rationale |
|---|---|
| cloudtrail:StopLogging | Prevent interruption of security logging |
| cloudtrail:DeleteTrail | Protect logging infrastructure |
| cloudtrail:UpdateTrail | Prevent unauthorized trail modification |
| iam:CreateAccessKey | Prevent unauthorized credential creation |
| iam:AttachRolePolicy | Restrict privilege expansion |
| iam:PutRolePolicy | Prevent unauthorized inline policy changes |
| iam:PassRole | Restrict unauthorized role delegation |
| iam:UpdateAssumeRolePolicy | Protect role trust relationships |

These explicit denies provide additional protection against
selected sensitive operations.

They do not independently cover every possible privilege
escalation technique.

### 5.2 Resource Scope

The cloudtrail:LookupEvents action does not support
resource-level permissions.

Therefore, the policy uses:

```json
"Resource": "*"
```

The wildcard resource is required for this API action.

The policy does not grant wildcard actions such as:

- cloudtrail:*
- iam:*
- *

The permitted API action remains explicitly restricted.

However, this policy does not provide event-level or
tenant-level access isolation.

## 6. IAM Permissions Boundary

Policy location:

`infrastructure/iam/investigation_permissions_boundary.json`

The permissions boundary allows only:

- cloudtrail:LookupEvents

It also contains an explicit Deny statement using NotAction
to deny all other AWS actions.

A permissions boundary does not grant permissions.

It establishes a maximum permission scope for identity-based
permissions granted to an IAM principal.

The proposed investigation role must have both an appropriate
identity-based policy and the permissions boundary attached.

## 7. Effective Authorization Model

For identity-based authorization, the permitted actions must
fall within both the identity-based policy and the permissions
boundary.

Conceptually:

Effective identity-based permissions =
Identity policy permissions INTERSECT Permissions boundary

Other applicable AWS authorization controls may further
restrict access.

An applicable explicit deny overrides an allow.

AWS authorization evaluation can also involve:

- Service control policies.
- Resource control policies.
- Session policies.
- Resource-based policies.
- Principal and request context.

The simplified intersection model is not a complete
representation of every AWS authorization scenario.

## 8. Expected Authorization Matrix

| AWS Action | Expected Decision |
|---|---|
| cloudtrail:LookupEvents | Allowed, subject to other applicable controls |
| cloudtrail:StopLogging | Explicit deny |
| cloudtrail:DeleteTrail | Explicit deny |
| cloudtrail:UpdateTrail | Explicit deny |
| iam:CreateAccessKey | Explicit deny |
| iam:AttachRolePolicy | Explicit deny |
| iam:PutRolePolicy | Explicit deny |
| iam:PassRole | Explicit deny |
| iam:UpdateAssumeRolePolicy | Explicit deny |
| s3:DeleteObject | Explicit deny |
| ec2:TerminateInstances | Explicit deny |
| sts:AssumeRole | Explicit deny |
| bedrock:InvokeModel | Explicit deny |
| Other AWS actions | Explicit deny |

These are expected policy decisions when the proposed policies
are correctly deployed and remain attached.

They are not observed live AWS authorization results.

## 9. Defense-in-Depth Architecture

### Layer 1: AI Tool Selection

The language model assists with investigation tool selection.

The model is not treated as an authorization authority.

### Layer 2: Deterministic Guardrails

Application-level controls validate:

- Approved tool names.
- Required parameters.
- Source IP addresses.
- Investigation tool execution limits.

### Layer 3: Tool Executor

The executor restricts execution to approved read-only tools
and rejects unauthorized tool requests.

### Layer 4: MCP Client and Server

The MCP integration provides:

- Explicit tool mapping.
- Parameter validation.
- Response consistency validation.
- Timeout handling.
- Failure handling without direct execution fallback.

The current local STDIO transport is not an operating-system
sandbox or authenticated multi-tenant security boundary.

### Layer 5: Proposed AWS IAM Controls

The proposed IAM execution role restricts AWS API permissions
to CloudTrail event lookup.

This layer requires deployment before it can enforce AWS
authorization decisions.

### Layer 6: Investigation Audit Trail

SentinelAI records investigation state transitions,
tool attempts, and successful tool executions.

Audit records support investigation accountability.

The current local audit storage is not tamper-resistant.

## 10. Credential Management Requirements

Future AWS integration should follow these requirements:

- Do not hardcode AWS access keys.
- Do not commit AWS credentials to GitHub.
- Prefer temporary credentials.
- Prefer workload-specific IAM roles.
- Use the AWS SDK credential provider chain.
- Restrict access to credential-bearing environments.
- Prevent credentials from entering LLM prompts.
- Prevent credentials from appearing in application logs.
- Avoid granting AWS credentials directly to the language model.

The exact role trust policy must be designed according to
the selected deployment environment.

No role trust policy is deployed as part of Day 18.

## 11. Separation of Duties

The investigation role should not be responsible for:

- Creating or modifying IAM policies.
- Attaching or removing permissions boundaries.
- Creating AWS users or access keys.
- Modifying CloudTrail configurations.
- Performing automated remediation.
- Administering AWS infrastructure.

Infrastructure administration should use a separate,
appropriately authorized administrative identity.

Administrative access to modify the investigation role
must be independently controlled and monitored.

## 12. Future Permission Expansion

Additional AWS integrations may require permissions beyond
CloudTrail event lookup.

Examples include:

- S3-based CloudTrail log ingestion.
- Amazon Bedrock model invocation.
- Centralized audit storage.
- Cross-account investigations.

The existing investigation permissions boundary intentionally
does not permit these operations.

Future integrations should preferably use separate
workload-specific roles where appropriate.

Any permission expansion must undergo:

1. Security requirements analysis.
2. Least-privilege policy design.
3. Threat modeling.
4. Policy validation.
5. Security regression testing.
6. Controlled deployment and authorization testing.

## 13. Automated Policy Security Validation

Test file:

`tests/test_iam_policies.py`

The automated test suite validates:

- Policy file existence.
- IAM policy version.
- Statement structure.
- Approved action restrictions.
- Wildcard action prevention.
- Eight selected explicit deny restrictions.
- Expected statement identifiers.
- Absence of an explicit deny conflict for the approved action.
- Permissions boundary structure.
- Explicit deny coverage using NotAction.
- Unexpected policy field detection.

### Day 18 Validation Results

| Validation | Result |
|---|---|
| Existing baseline tests | 105 passed |
| New IAM policy tests | 24 passed |
| Complete regression suite | 129 passed |
| Failed tests | 0 |
| IAM policy test duration | 0.21 seconds |
| Full regression duration | 7.54 seconds |

Test suite growth compared with Day 17: 22.86%.

These results represent local static policy configuration
validation and application regression testing.

They do not represent AWS IAM Policy Simulator results
or live AWS authorization testing.

## 14. Future AWS Deployment Validation

Before production use, the following activities are required:

- Validate policies using AWS IAM Access Analyzer.
- Design and review the IAM role trust policy.
- Create a dedicated investigation execution role.
- Attach the identity-based policy.
- Attach the managed permissions boundary.
- Review applicable organizational security controls.
- Validate expected permissions using AWS policy simulation.
- Verify permitted CloudTrail lookup in a controlled account.
- Verify denied operations through safe authorization tests.
- Review CloudTrail records for investigation activity.
- Confirm credential isolation and secure session management.
- Verify that unauthorized principals cannot modify the role.

Destructive AWS operations should not be executed against
production resources for validation purposes.

## 15. Security Limitations and Residual Risks

The current implementation has the following limitations:

- AWS IAM policies have not been deployed.
- Live AWS authorization has not been verified.
- CloudTrail data remains synthetic.
- Local policy tests are not a complete IAM policy simulator.
- CloudTrail lookup permissions do not enforce event-level
  tenant isolation.
- The permissions boundary must remain attached and unchanged.
- Privileged administrators may modify IAM configurations.
- The local MCP subprocess is not sandboxed.
- MCP caller authentication is not implemented.
- Audit storage is not tamper-resistant.
- Production credential isolation is not yet implemented.

These limitations must be addressed before the platform
is considered production-ready.

## 16. Security References

- AWS IAM Permissions Boundaries:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html

- AWS IAM Policy Evaluation Logic:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html

- AWS IAM Security Best Practices:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html

- AWS CloudTrail Service Authorization Reference:
  https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscloudtrail.html

- AWS IAM Access Analyzer Policy Validation:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html

## 17. Conclusion

SentinelAI's proposed IAM security architecture establishes
a restrictive authorization model for future AWS CloudTrail
investigations.

The combination of deterministic application guardrails,
controlled MCP execution, least-privilege IAM policies,
and a restrictive permissions boundary provides a layered
security design.

Day 18 introduces locally validated IAM policy configurations
without expanding the existing application's runtime
privileges.

Future AWS integration must independently validate the
proposed authorization model before production deployment.