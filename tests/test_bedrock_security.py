import json
from pathlib import Path
from unittest.mock import patch

import boto3
import pytest

from botocore.exceptions import (
    NoCredentialsError,
    EndpointConnectionError,
)
from botocore.stub import Stubber

from src.agents.providers.bedrock_config import (
    ALLOWED_MODELS,
    ALLOWED_REGIONS,
    BedrockConfig,
    BedrockConfigurationError,
)
from src.agents.providers.bedrock_provider import (
    BedrockProvider,
    BedrockProviderError,
    MAX_RESPONSE_CHARS,
)
from src.agents.providers.analysis_policy import (
    CloudAnalysisAuthorizationError,
)
from src.agents.llm_client import generate_security_analysis


POLICY_PATH = (
    Path(__file__).resolve().parents[1]
    / "infrastructure/iam/bedrock_invoke_model_policy.json"
)

MODEL = "amazon.nova-micro-v1:0"
REGION = "us-east-1"


def config():
    return BedrockConfig(True, REGION, MODEL)


def response():
    return {
        "stopReason": "end_turn",
        "output": {
            "message": {
                "role": "assistant",
                "content": [{"text": "Analyst review required."}],
            }
        },
    }


@pytest.fixture(autouse=True)
def safe_environment(monkeypatch):
    settings = {
        "SENTINELAI_EXECUTION_MODE": "legacy",
        "SENTINELAI_DATA_SOURCE": "synthetic",
        "SENTINELAI_LLM_PROVIDER": "bedrock",
        "SENTINELAI_BEDROCK_ENABLED": "true",
        "SENTINELAI_BEDROCK_REGION": REGION,
        "SENTINELAI_BEDROCK_MODEL_ID": MODEL,
    }

    for key, value in settings.items():
        monkeypatch.setenv(key, value)

    for key in (
        "SENTINELAI_TENANT_ID",
        "AWS_BEARER_TOKEN_BEDROCK",
        "AWS_PROFILE",
        "AWS_DEFAULT_PROFILE",
    ):
        monkeypatch.delenv(key, raising=False)


@pytest.fixture
def policy():
    return json.loads(
        POLICY_PATH.read_text(encoding="utf-8")
    )


@pytest.fixture
def sdk_client():
    with patch(
        "src.agents.providers.bedrock_provider.boto3.client"
    ) as client:

        client.return_value.converse.return_value = response()

        yield client


def test_policy_structure(policy):
    assert policy["Version"] == "2012-10-17"
    assert len(policy["Statement"]) == 1


def test_policy_minimum_action(policy):
    statement = policy["Statement"][0]

    assert statement["Effect"] == "Allow"
    assert statement["Action"] == ["bedrock:InvokeModel"]


def test_policy_model_matches_allowlist(policy):
    expected = {
        f"arn:aws:bedrock:{region}::foundation-model/{model}"
        for region in ALLOWED_REGIONS
        for model in ALLOWED_MODELS
    }

    assert set(
        policy["Statement"][0]["Resource"]
    ) == expected


def test_policy_region_condition(policy):
    assert policy["Statement"][0]["Condition"] == {
        "StringEquals": {
            "aws:RequestedRegion": REGION
        }
    }


@pytest.mark.parametrize(
    "field,value",
    [
        ("region", None),
        ("region", []),
        ("model_id", 123),
        ("model_id", []),
    ],
)
def test_invalid_configuration_types(field, value):
    settings = {
        "enabled": True,
        "region": REGION,
        "model_id": MODEL,
    }

    settings[field] = value

    with pytest.raises(BedrockConfigurationError):
        BedrockConfig(**settings)


@pytest.mark.parametrize(
    "token", ["", "test-bearer-token-not-real"]
)
def test_bearer_auth_denied(
    monkeypatch, sdk_client, token
):
    monkeypatch.setenv(
        "AWS_BEARER_TOKEN_BEDROCK", token
    )

    with pytest.raises(
        BedrockProviderError,
        match="bedrock_bearer_auth_not_allowed",
    ):
        BedrockProvider(config()).generate(
            "system", "synthetic evidence"
        )

    sdk_client.assert_not_called()


def test_bearer_denied_with_cached_client(
    monkeypatch, sdk_client
):
    provider = BedrockProvider(config())

    provider.generate("system", "synthetic evidence")

    monkeypatch.setenv(
        "AWS_BEARER_TOKEN_BEDROCK", "test-token"
    )

    with pytest.raises(BedrockProviderError):
        provider.generate("system", "synthetic evidence")

    sdk_client.return_value.converse.assert_called_once()


def test_sdk_endpoint_and_auth_configuration(sdk_client):
    BedrockProvider(config()).generate(
        "system", "synthetic evidence"
    )

    kwargs = sdk_client.call_args.kwargs

    assert kwargs["endpoint_url"] == (
        "https://bedrock-runtime.us-east-1.amazonaws.com"
    )

    assert kwargs["verify"] is True
    assert kwargs["config"].signature_version == "v4"


@pytest.mark.parametrize(
    "error,reason",
    [
        (
            NoCredentialsError(),
            "aws_credentials_unavailable",
        ),
        (
            EndpointConnectionError(
                endpoint_url="https://example.invalid"
            ),
            "bedrock_transport_error",
        ),
        (
            RuntimeError("Sensitive internal details"),
            "bedrock_request_failed",
        ),
    ],
)
def test_sanitized_failures(sdk_client, error, reason):
    sdk_client.return_value.converse.side_effect = error

    with pytest.raises(BedrockProviderError) as exc:
        BedrockProvider(config()).generate(
            "system", "evidence"
        )

    assert str(exc.value) == reason
    assert exc.value.__suppress_context__ is True


@pytest.mark.parametrize(
    "role,blocks",
    [
        ("user", [{"text": "Unexpected role"}]),
        (
            "assistant",
            [
                {"text": "Summary"},
                {"toolUse": {}},
            ],
        ),
        (
            "assistant",
            [{"text": "X" * (MAX_RESPONSE_CHARS + 1)}],
        ),
    ],
)
def test_restricted_responses(
    sdk_client, role, blocks
):
    data = response()
    data["output"]["message"]["role"] = role
    data["output"]["message"]["content"] = blocks

    sdk_client.return_value.converse.return_value = data

    with pytest.raises(BedrockProviderError):
        BedrockProvider(config()).generate(
            "system", "evidence"
        )


@pytest.mark.parametrize("provider", ["bedrock", "claude"])
@pytest.mark.parametrize(
    "field",
    [
        "aws_access_key_id",
        "secretAccessKey",
        "sessionToken",
        "password",
        "api_key",
    ],
)
def test_credential_fields_denied(
    monkeypatch, provider, field
):
    monkeypatch.setenv(
        "SENTINELAI_LLM_PROVIDER", provider
    )

    evidence = {
        "nested": [
            {field: "synthetic-placeholder"}
        ]
    }

    with patch(
        "src.agents.llm_client.get_llm_provider"
    ) as factory:

        with pytest.raises(
            CloudAnalysisAuthorizationError,
            match="restricted_cloud_evidence",
        ):
            generate_security_analysis(
                evidence,
                evidence_source="synthetic",
            )

        factory.assert_not_called()


@pytest.mark.parametrize(
    "value", [float("nan"), object()]
)
def test_invalid_json_cloud_evidence(value):
    with patch(
        "src.agents.llm_client.get_llm_provider"
    ) as factory:

        with pytest.raises(
            CloudAnalysisAuthorizationError,
            match="invalid_cloud_evidence",
        ):
            generate_security_analysis(
                {"value": value},
                evidence_source="synthetic",
            )

        factory.assert_not_called()


def test_serialized_snapshot_is_rechecked():
    actual_dumps = json.dumps

    def contaminated_serialization(*args, **kwargs):
        return actual_dumps(
            {"tenant_id": "tenant-b"},
            **kwargs
        )

    with (
        patch(
            "src.agents.llm_client.json.dumps",
            side_effect=contaminated_serialization,
        ),
        patch(
            "src.agents.llm_client.get_llm_provider"
        ) as factory,
    ):
        with pytest.raises(CloudAnalysisAuthorizationError):
            generate_security_analysis(
                {"alert_type": "BRUTE_FORCE"},
                evidence_source="synthetic",
            )

        factory.assert_not_called()


def test_real_sdk_contract_with_stubber():
    # Deliberately fake test credentials; no network calls.
    session = boto3.Session(
        aws_access_key_id="test",
        aws_secret_access_key="test",
        aws_session_token="test",
        region_name=REGION,
    )

    runtime = session.client(
        "bedrock-runtime",
        endpoint_url=(
            "https://bedrock-runtime.us-east-1.amazonaws.com"
        ),
    )

    expected_params = {
        "modelId": MODEL,
        "system": [{"text": "system"}],
        "messages": [
            {
                "role": "user",
                "content": [{"text": "synthetic evidence"}],
            }
        ],
        "inferenceConfig": {
            "maxTokens": 1024,
            "temperature": 0,
        },
    }

    data = response()

    data["usage"] = {
        "inputTokens": 10,
        "outputTokens": 4,
        "totalTokens": 14,
    }

    data["metrics"] = {"latencyMs": 1}

    try:
        with Stubber(runtime) as stubber:
            stubber.add_response(
                "converse",
                data,
                expected_params,
            )

            with patch(
                "src.agents.providers.bedrock_provider.boto3.client",
                return_value=runtime,
            ):
                result = BedrockProvider(config()).generate(
                    "system", "synthetic evidence"
                )

            assert result == "Analyst review required."
            stubber.assert_no_pending_responses()

    finally:
        runtime.close()