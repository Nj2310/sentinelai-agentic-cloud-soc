"""Optional Amazon Bedrock text-generation provider."""

import os
import boto3

from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
)

from src.agents.providers.base import LLMProvider
from src.agents.providers.bedrock_config import (
    BedrockConfig,
    load_bedrock_config,
)


MAX_PROMPT_CHARS = 32768
MAX_OUTPUT_TOKENS = 1024
MAX_RESPONSE_CHARS = 32768


class BedrockProviderError(RuntimeError):
    """Sanitized Bedrock execution failure."""


class BedrockProvider(LLMProvider):

    def __init__(self, config: BedrockConfig | None = None):
        self.config = (
            load_bedrock_config()
            if config is None
            else config
        )

        if not isinstance(self.config, BedrockConfig):
            raise TypeError("Invalid Bedrock configuration")

        # Initialize the AWS client only when generation is requested.
        self._client = None

    def _get_client(self):
        if self._client is None:
            self._client = boto3.client(
                "bedrock-runtime",
                region_name=self.config.region,
                endpoint_url=(
                    f"https://bedrock-runtime."
                    f"{self.config.region}.amazonaws.com"
                ),
                verify=True,
                config=Config(
                    signature_version="v4",
                    connect_timeout=5,
                    read_timeout=30,
                    retries={
                        "mode": "standard",
                        "total_max_attempts": 1,
                    },
                ),
            )

        return self._client

    @staticmethod
    def _validate_prompts(system_prompt, user_prompt):
        for prompt in (system_prompt, user_prompt):
            if not isinstance(prompt, str) or not prompt.strip():
                raise BedrockProviderError("invalid_prompt")

        if len(system_prompt) + len(user_prompt) > MAX_PROMPT_CHARS:
            raise BedrockProviderError("prompt_limit_exceeded")

    @staticmethod
    def _extract_text(response):
        if not isinstance(response, dict):
            raise BedrockProviderError("invalid_response")

        if response.get("stopReason") != "end_turn":
            raise BedrockProviderError("incomplete_or_blocked_response")

        output = response.get("output")

        if not isinstance(output, dict):
            raise BedrockProviderError("invalid_response")

        message = output.get("message")

        if not isinstance(message, dict):
            raise BedrockProviderError("invalid_response")

        if message.get("role") != "assistant":
            raise BedrockProviderError("invalid_response_role")

        blocks = message.get("content")

        if not isinstance(blocks, list) or not blocks:
            raise BedrockProviderError("invalid_response_content")

        parts = []
        total_chars = 0

        for block in blocks:
            if (
                not isinstance(block, dict)
                or set(block) != {"text"}
                or not isinstance(block["text"], str)
            ):
                raise BedrockProviderError(
                    "unsupported_response_content"
                )

            total_chars += len(block["text"])

            if total_chars > MAX_RESPONSE_CHARS:
                raise BedrockProviderError(
                    "response_limit_exceeded"
                )

            parts.append(block["text"])

        result = "".join(parts).strip()

        if not result:
            raise BedrockProviderError("empty_response")

        return result

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
    ) -> str:

        self._validate_prompts(system_prompt, user_prompt)

        if "AWS_BEARER_TOKEN_BEDROCK" in os.environ:
            raise BedrockProviderError(
                "bedrock_bearer_auth_not_allowed"
            )

        try:
            response = self._get_client().converse(
                modelId=self.config.model_id,
                system=[{"text": system_prompt}],
                messages=[
                    {
                        "role": "user",
                        "content": [{"text": user_prompt}],
                    }
                ],
                inferenceConfig={
                    "maxTokens": MAX_OUTPUT_TOKENS,
                    "temperature": 0,
                },
            )

        except NoCredentialsError:
            raise BedrockProviderError(
                "aws_credentials_unavailable"
            ) from None

        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")

            reasons = {
                "AccessDeniedException": "access_denied",
                "ThrottlingException": "request_throttled",
                "ValidationException": "request_rejected",
            }

            raise BedrockProviderError(
                reasons.get(code, "bedrock_request_failed")
            ) from None

        except BotoCoreError:
            raise BedrockProviderError(
                "bedrock_transport_error"
            ) from None

        except Exception:
            raise BedrockProviderError(
                "bedrock_request_failed"
            ) from None

        return self._extract_text(response)