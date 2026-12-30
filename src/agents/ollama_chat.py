"""
SentinelAI - Bounded Ollama Client

The Ollama library waits indefinitely by default. This shared
client limits how long an unresponsive model can block a request.
"""

import httpx
from ollama import Client


OLLAMA_CONNECT_TIMEOUT_SECONDS = 5

# Allows for a cold model load on slower local hardware.
OLLAMA_RESPONSE_TIMEOUT_SECONDS = 180


_client = Client(
    timeout=httpx.Timeout(
        OLLAMA_RESPONSE_TIMEOUT_SECONDS,
        connect=OLLAMA_CONNECT_TIMEOUT_SECONDS,
    )
)


def chat(**kwargs):
    """Send a chat request; raise httpx.TimeoutException on timeout."""

    return _client.chat(**kwargs)
