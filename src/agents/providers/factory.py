import os

from src.agents.providers.base import LLMProvider
from src.agents.providers.ollama_provider import OllamaProvider


SUPPORTED_PROVIDERS = frozenset({
    "ollama",
    "claude",
    "bedrock",
})


def get_configured_provider_name() -> str:
    name = os.getenv(
        "SENTINELAI_LLM_PROVIDER", "ollama"
    ).strip().lower()

    if name not in SUPPORTED_PROVIDERS:
        raise ValueError("Unsupported LLM provider")

    return name


def get_llm_provider(
    *,
    provider_name: str | None = None,
) -> LLMProvider:

    name = (
        get_configured_provider_name()
        if provider_name is None
        else provider_name
    )

    if name == "ollama":
        return OllamaProvider()

    if name == "claude":
        from src.agents.providers.claude_provider import ClaudeProvider
        return ClaudeProvider()

    if name == "bedrock":
        from src.agents.providers.bedrock_provider import BedrockProvider
        return BedrockProvider()

    raise ValueError("Unsupported LLM provider")
