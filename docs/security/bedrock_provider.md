# Amazon Bedrock Provider Security Design

## Architecture

The provider factory supports Ollama, Claude and Amazon Bedrock.

Bedrock is integrated into the optional security-analysis summary
path. Agent tool selection remains local Ollama. Bedrock does not
authorize MCP tools or execute remediation.

## Trusted Configuration

| Environment variable | Approved value |
|---|---|
| SENTINELAI_LLM_PROVIDER | bedrock |
| SENTINELAI_BEDROCK_ENABLED | true |
| SENTINELAI_BEDROCK_REGION | us-east-1 |
| SENTINELAI_BEDROCK_MODEL_ID | amazon.nova-micro-v1:0 |
| SENTINELAI_EXECUTION_MODE | legacy |
| SENTINELAI_DATA_SOURCE | synthetic |

These are configuration values for an explicitly authorized future
deployment, not instructions to invoke a live cloud model.

Ollama remains the default provider.

## Cloud Evidence Authorization

Cloud summaries require an explicit synthetic evidence designation
from trusted application code via `evidence_source="synthetic"`.

The investigator accepts the corresponding
`analysis_evidence_source="synthetic"` argument.

Missing provenance designations, tenant-scoped inputs, live AWS
mode, restricted metadata and credential-like fields are rejected
before provider construction.

The serialized JSON snapshot is independently revalidated.

## Bedrock Runtime Controls

- Explicit enablement.
- Single approved model and region.
- Lazy AWS client initialization.
- SigV4 configuration and TLS verification.
- Rejection of the Bedrock bearer-token environment variable.
- Configured connection and read timeouts.
- No automatic SDK inference retries.
- Bounded prompt length and output token configuration.
- Text-only response validation.
- Rejection of incomplete or unsupported responses.
- Sanitized failures without automatic provider fallback.

## IAM Policy

The proposed identity policy is located at:

`infrastructure/iam/bedrock_invoke_model_policy.json`

It grants bedrock:InvokeModel for the approved foundation-model
resource in us-east-1.

The policy is not deployed and does not establish effective AWS
permissions. Other attached policies and organization controls
must be evaluated before deployment.

## Offline Verification

~~~powershell
python -m pytest tests/test_bedrock_provider.py tests/test_bedrock_integration.py tests/test_bedrock_security.py -q
python -m pytest -q
~~~

Verified results:

- 91 Day 23 tests passed.
- 748 full regression tests passed.
- Botocore Stubber verified the Converse request and response contract.
- No live AWS model invocation was performed.

## Limitations

- Live AWS authentication, model access and IAM enforcement are unverified.
- Synthetic evidence designations require a trusted caller.
- Metadata filtering is not comprehensive data loss prevention.
- Low-level provider adapters are not independent authorization boundaries.
- The IAM policy is an undeployed proposal.
- Production tenant authentication, secure credential management and
  infrastructure-level authorization remain future requirements.
- Model behavior and real cloud response quality remain unverified.

## References

- https://docs.aws.amazon.com/bedrock/latest/userguide/inference-prereq.html
- https://docs.aws.amazon.com/boto3/latest/reference/services/bedrock-runtime/client/converse.html
- https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html
