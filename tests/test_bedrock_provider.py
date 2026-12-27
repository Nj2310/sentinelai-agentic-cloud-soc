from unittest.mock import Mock, patch

import pytest

from botocore.exceptions import ClientError

from src.agents.providers.bedrock_config import (
    BedrockConfig,
    BedrockConfigurationError,
    load_bedrock_config,
)

from src.agents.providers.bedrock_provider import (
    BedrockProvider,
    BedrockProviderError,
)


@pytest.fixture(autouse=True)
def clear_bearer_token(monkeypatch):
    monkeypatch.delenv(
        "AWS_BEARER_TOKEN_BEDROCK", raising=False
    )


def valid_config():
    return BedrockConfig(
        enabled=True,
        region="us-east-1",
        model_id="amazon.nova-micro-v1:0",
    )


def valid_response():
    return {
        "stopReason": "end_turn",
        "output": {
            "message": {
                "role": "assistant",
                "content": [
                    {"text": "Review synthetic login activity."}
                ],
            }
        },
    }


@pytest.fixture
def bedrock_env(monkeypatch):
    monkeypatch.setenv(
        "SENTINELAI_BEDROCK_ENABLED", "true"
    )
    monkeypatch.setenv(
        "SENTINELAI_BEDROCK_REGION", "us-east-1"
    )
    monkeypatch.setenv(
        "SENTINELAI_BEDROCK_MODEL_ID",
        "amazon.nova-micro-v1:0",
    )


def test_valid_configuration(bedrock_env):
    assert load_bedrock_config() == valid_config()


@pytest.mark.parametrize(
    "setting,value",
    [
        ("SENTINELAI_BEDROCK_ENABLED", ""),
        ("SENTINELAI_BEDROCK_ENABLED", "false"),
        ("SENTINELAI_BEDROCK_REGION", ""),
        ("SENTINELAI_BEDROCK_REGION", "invalid"),
        ("SENTINELAI_BEDROCK_MODEL_ID", ""),
        ("SENTINELAI_BEDROCK_MODEL_ID", "unknown-model"),
        (
            "SENTINELAI_BEDROCK_MODEL_ID",
            "us.amazon.nova-micro-v1:0",
        ),
    ],
)
def test_invalid_configuration(
    bedrock_env, monkeypatch, setting, value
):
    monkeypatch.setenv(setting, value)

    with pytest.raises(BedrockConfigurationError):
        load_bedrock_config()


@patch("src.agents.providers.bedrock_provider.boto3.client")
def test_client_initialization_is_lazy(mock_client):
    BedrockProvider(valid_config())

    mock_client.assert_not_called()


@patch("src.agents.providers.bedrock_provider.boto3.client")
def test_generate_text(mock_client):
    runtime = Mock()
    runtime.converse.return_value = valid_response()
    mock_client.return_value = runtime

    provider = BedrockProvider(valid_config())

    result = provider.generate(
        "Analyze synthetic evidence.",
        "Review failed login events.",
    )

    assert result == "Review synthetic login activity."

    runtime.converse.assert_called_once_with(
        modelId="amazon.nova-micro-v1:0",
        system=[{"text": "Analyze synthetic evidence."}],
        messages=[
            {
                "role": "user",
                "content": [
                    {"text": "Review failed login events."}
                ],
            }
        ],
        inferenceConfig={
            "maxTokens": 1024,
            "temperature": 0,
        },
    )

    assert mock_client.call_args.args[0] == "bedrock-runtime"
    assert mock_client.call_args.kwargs["region_name"] == "us-east-1"

    sdk_config = mock_client.call_args.kwargs["config"]

    assert sdk_config.retries["total_max_attempts"] == 1


@pytest.mark.parametrize(
    "system,user",
    [
        ("", "evidence"),
        ("system", ""),
        (None, "evidence"),
        ("system", 123),
        ("system", "X" * 32769),
    ],
)
@patch("src.agents.providers.bedrock_provider.boto3.client")
def test_invalid_prompts(mock_client, system, user):
    provider = BedrockProvider(valid_config())

    with pytest.raises(BedrockProviderError):
        provider.generate(system, user)

    mock_client.assert_not_called()


@pytest.mark.parametrize(
    "response",
    [
        None,
        {},
        {"stopReason": "max_tokens"},
        {"stopReason": "guardrail_intervened"},
        {
            "stopReason": "end_turn",
            "output": {},
        },
        {
            "stopReason": "end_turn",
            "output": {
                "message": {
                    "role": "assistant",
                    "content": [{"toolUse": {}}],
                }
            },
        },
        {
            "stopReason": "end_turn",
            "output": {
                "message": {
                    "role": "assistant",
                    "content": [{"text": " "}],
                }
            },
        },
    ],
)
@patch("src.agents.providers.bedrock_provider.boto3.client")
def test_invalid_responses(mock_client, response):
    mock_client.return_value.converse.return_value = response

    provider = BedrockProvider(valid_config())

    with pytest.raises(BedrockProviderError):
        provider.generate("system", "synthetic evidence")


@pytest.mark.parametrize(
    "code,expected",
    [
        ("AccessDeniedException", "access_denied"),
        ("ThrottlingException", "request_throttled"),
        ("ValidationException", "request_rejected"),
        ("UnknownError", "bedrock_request_failed"),
    ],
)
@patch("src.agents.providers.bedrock_provider.boto3.client")
def test_sanitized_errors(mock_client, code, expected):
    runtime = mock_client.return_value

    runtime.converse.side_effect = ClientError(
        {
            "Error": {
                "Code": code,
                "Message": "Sensitive internal error details",
            }
        },
        "Converse",
    )

    provider = BedrockProvider(valid_config())

    with pytest.raises(BedrockProviderError) as exc:
        provider.generate("system", "synthetic evidence")

    assert str(exc.value) == expected
    runtime.converse.assert_called_once()