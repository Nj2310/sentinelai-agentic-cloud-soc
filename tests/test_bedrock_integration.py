from types import SimpleNamespace
from unittest.mock import patch

import pytest

from botocore.exceptions import ClientError

from src.agents.providers.factory import get_llm_provider
from src.agents.providers.bedrock_provider import (
    BedrockProvider,
    BedrockProviderError,
)
from src.agents.providers.bedrock_config import (
    BedrockConfigurationError,
)
from src.agents.providers.analysis_policy import (
    CloudAnalysisAuthorizationError,
)
from src.agents.llm_client import generate_security_analysis
from src.agents.investigator import investigate_alert
from src.agents.tenant_context import create_tenant_context


@pytest.fixture(autouse=True)
def clear_bearer_token(monkeypatch):
    monkeypatch.delenv(
        "AWS_BEARER_TOKEN_BEDROCK", raising=False
    )


EVIDENCE = {
    "alert_type": "BRUTE_FORCE",
    "source_ip": "198.51.100.50",
    "failed_attempts": 5,
}


@pytest.fixture(autouse=True)
def cloud_env(monkeypatch):
    settings = {
        "SENTINELAI_LLM_PROVIDER": "bedrock",
        "SENTINELAI_BEDROCK_ENABLED": "true",
        "SENTINELAI_BEDROCK_REGION": "us-east-1",
        "SENTINELAI_BEDROCK_MODEL_ID": "amazon.nova-micro-v1:0",
        "SENTINELAI_EXECUTION_MODE": "legacy",
        "SENTINELAI_DATA_SOURCE": "synthetic",
        "ANTHROPIC_API_KEY": "test-key-not-real",
    }

    for name, value in settings.items():
        monkeypatch.setenv(name, value)

    monkeypatch.delenv(
        "SENTINELAI_TENANT_ID", raising=False
    )


@pytest.fixture(autouse=True)
def cloud_clients():
    with (
        patch(
            "src.agents.providers.bedrock_provider.boto3.client"
        ) as bedrock,
        patch(
            "src.agents.providers.claude_provider.Anthropic"
        ) as claude,
    ):
        bedrock.return_value.converse.return_value = {
            "stopReason": "end_turn",
            "output": {
                "message": {
                    "role": "assistant",
                    "content": [
                        {"text": "Analyst review recommended."}
                    ],
                }
            },
        }

        claude.return_value.messages.create.return_value = (
            SimpleNamespace(
                content=[
                    SimpleNamespace(
                        type="text",
                        text="Analyst review recommended.",
                    )
                ]
            )
        )

        yield bedrock, claude


def test_factory_selects_bedrock(cloud_clients):
    bedrock, _ = cloud_clients

    assert isinstance(get_llm_provider(), BedrockProvider)

    bedrock.assert_not_called()


def test_factory_denies_disabled_bedrock(monkeypatch):
    monkeypatch.setenv(
        "SENTINELAI_BEDROCK_ENABLED", "false"
    )

    with pytest.raises(BedrockConfigurationError):
        get_llm_provider()


def test_authorized_bedrock_analysis(cloud_clients):
    bedrock, _ = cloud_clients

    result = generate_security_analysis(
        EVIDENCE,
        evidence_source="synthetic",
    )

    assert result == "Analyst review recommended."
    bedrock.return_value.converse.assert_called_once()


def test_authorized_claude_analysis(
    monkeypatch, cloud_clients
):
    monkeypatch.setenv("SENTINELAI_LLM_PROVIDER", "claude")

    _, claude = cloud_clients

    result = generate_security_analysis(
        EVIDENCE,
        evidence_source="synthetic",
    )

    assert result == "Analyst review recommended."
    claude.return_value.messages.create.assert_called_once()


def test_default_ollama_preserved(monkeypatch):
    monkeypatch.delenv(
        "SENTINELAI_LLM_PROVIDER", raising=False
    )

    with patch(
        "src.agents.llm_client.get_llm_provider"
    ) as factory:

        factory.return_value.generate.return_value = (
            "Local analysis"
        )

        assert generate_security_analysis(EVIDENCE) == (
            "Local analysis"
        )

        factory.assert_called_once_with(
            provider_name="ollama"
        )


@pytest.mark.parametrize("provider", ["bedrock", "claude"])
@pytest.mark.parametrize("source", [None, "aws", "tenant"])
def test_cloud_source_denied(
    monkeypatch, provider, source
):
    monkeypatch.setenv(
        "SENTINELAI_LLM_PROVIDER", provider
    )

    with patch(
        "src.agents.llm_client.get_llm_provider"
    ) as factory:

        with pytest.raises(CloudAnalysisAuthorizationError):
            generate_security_analysis(
                EVIDENCE,
                evidence_source=source,
            )

        factory.assert_not_called()


@pytest.mark.parametrize("provider", ["bedrock", "claude"])
@pytest.mark.parametrize(
    "setting,value",
    [
        ("SENTINELAI_EXECUTION_MODE", "tenant"),
        ("SENTINELAI_TENANT_ID", ""),
        ("SENTINELAI_DATA_SOURCE", "aws"),
        ("SENTINELAI_DATA_SOURCE", "invalid"),
    ],
)
def test_configured_scope_denied(
    monkeypatch, provider, setting, value
):
    monkeypatch.setenv(
        "SENTINELAI_LLM_PROVIDER", provider
    )
    monkeypatch.setenv(setting, value)

    with patch(
        "src.agents.llm_client.get_llm_provider"
    ) as factory:

        with pytest.raises(CloudAnalysisAuthorizationError):
            generate_security_analysis(
                EVIDENCE,
                evidence_source="synthetic",
            )

        factory.assert_not_called()


@pytest.mark.parametrize("provider", ["bedrock", "claude"])
@pytest.mark.parametrize(
    "metadata",
    [
        {"tenant_id": "tenant-a"},
        {"nested": [{"account_id": "111111111111"}]},
        {"source_metadata": {"mode": "aws"}},
    ],
)
def test_restricted_metadata_denied(
    monkeypatch, provider, metadata
):
    monkeypatch.setenv(
        "SENTINELAI_LLM_PROVIDER", provider
    )

    with patch(
        "src.agents.llm_client.get_llm_provider"
    ) as factory:

        with pytest.raises(CloudAnalysisAuthorizationError):
            generate_security_analysis(
                {**EVIDENCE, **metadata},
                evidence_source="synthetic",
            )

        factory.assert_not_called()


@pytest.mark.parametrize("provider", ["bedrock", "claude"])
@pytest.mark.parametrize(
    "mode,has_context",
    [("tenant", False), ("legacy", True)],
)
def test_programmatic_scope_denied(
    monkeypatch, provider, mode, has_context
):
    monkeypatch.setenv(
        "SENTINELAI_LLM_PROVIDER", provider
    )

    context = (
        create_tenant_context("tenant-a")
        if has_context
        else None
    )

    with patch(
        "src.agents.llm_client.get_llm_provider"
    ) as factory:

        with pytest.raises(CloudAnalysisAuthorizationError):
            generate_security_analysis(
                EVIDENCE,
                execution_mode=mode,
                tenant_context=context,
                evidence_source="synthetic",
            )

        factory.assert_not_called()


def test_legacy_investigator_bedrock(cloud_clients):
    bedrock, _ = cloud_clients

    alert = {
        **EVIDENCE,
        "alert_type": "IAM_SELF_ACCESS_KEY_CREATION",
        "actor": "synthetic-user",
        "severity": "medium",
    }

    with patch(
        "src.agents.investigator.lookup_login_activity",
        return_value={
            "event_count": 0,
            "matching_events": [],
        },
    ):
        result = investigate_alert(
            alert,
            use_ai=True,
            analysis_evidence_source="synthetic",
        )

    assert result["ai_analysis"] == "Analyst review recommended."
    bedrock.return_value.converse.assert_called_once()


@pytest.mark.parametrize("provider", ["bedrock", "claude"])
def test_tenant_investigator_cloud_denied(
    monkeypatch, provider
):
    monkeypatch.setenv(
        "SENTINELAI_LLM_PROVIDER", provider
    )

    context = create_tenant_context("tenant-a")

    with patch(
        "src.agents.llm_client.get_llm_provider"
    ) as factory:

        with pytest.raises(CloudAnalysisAuthorizationError):
            investigate_alert(
                EVIDENCE,
                use_ai=True,
                execution_mode="tenant",
                tenant_context=context,
                analysis_evidence_source="synthetic",
            )

        factory.assert_not_called()


def test_bedrock_failure_no_fallback(cloud_clients):
    bedrock, claude = cloud_clients

    bedrock.return_value.converse.side_effect = ClientError(
        {"Error": {"Code": "AccessDeniedException"}},
        "Converse",
    )

    with patch(
        "src.agents.providers.ollama_provider.chat"
    ) as ollama:

        with pytest.raises(
            BedrockProviderError,
            match="access_denied",
        ):
            generate_security_analysis(
                EVIDENCE,
                evidence_source="synthetic",
            )

        ollama.assert_not_called()
        claude.assert_not_called()