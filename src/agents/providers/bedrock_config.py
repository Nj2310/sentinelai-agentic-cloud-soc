"""Trusted configuration for SentinelAI's Bedrock provider."""

import os
from dataclasses import dataclass


class BedrockConfigurationError(ValueError):
    pass


ALLOWED_REGIONS = frozenset({"us-east-1"})

ALLOWED_MODELS = frozenset({
    "amazon.nova-micro-v1:0",
})


@dataclass(frozen=True, slots=True)
class BedrockConfig:
    enabled: bool
    region: str
    model_id: str

    def __post_init__(self):
        if self.enabled is not True:
            raise BedrockConfigurationError(
                "bedrock_not_enabled"
            )

        if type(self.region) is not str or self.region not in ALLOWED_REGIONS:
            raise BedrockConfigurationError(
                "unsupported_bedrock_region"
            )

        if type(self.model_id) is not str or self.model_id not in ALLOWED_MODELS:
            raise BedrockConfigurationError(
                "unsupported_bedrock_model"
            )


def load_bedrock_config() -> BedrockConfig:
    return BedrockConfig(
        enabled=(
            os.getenv(
                "SENTINELAI_BEDROCK_ENABLED", ""
            ).strip().lower() == "true"
        ),
        region=os.getenv(
            "SENTINELAI_BEDROCK_REGION", ""
        ).strip(),
        model_id=os.getenv(
            "SENTINELAI_BEDROCK_MODEL_ID", ""
        ).strip(),
    )