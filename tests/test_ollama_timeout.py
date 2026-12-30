"""Regression tests for bounded Ollama requests."""

import socket

import httpx
import pytest
from ollama import Client

from src.agents import ollama_chat, tool_selector
from src.agents.agentic_workflow import run_agentic_investigation
from src.agents.providers import ollama_provider


@pytest.fixture
def unresponsive_ollama(monkeypatch):
    """Point the shared client at a server that never replies."""

    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]

        monkeypatch.setattr(
            ollama_chat,
            "_client",
            Client(
                host=f"http://127.0.0.1:{port}",
                timeout=0.3,
                trust_env=False,
            ),
        )

        yield


def test_shared_client_has_finite_timeouts():
    timeout = ollama_chat._client._client.timeout

    assert timeout.connect == (
        ollama_chat.OLLAMA_CONNECT_TIMEOUT_SECONDS
    )
    assert timeout.read == (
        ollama_chat.OLLAMA_RESPONSE_TIMEOUT_SECONDS
    )
    assert None not in timeout.as_dict().values()


def test_all_ollama_callers_use_bounded_client():
    assert tool_selector.chat is ollama_chat.chat
    assert ollama_provider.chat is ollama_chat.chat


def test_provider_times_out(unresponsive_ollama):
    with pytest.raises(httpx.TimeoutException):
        ollama_provider.OllamaProvider().generate(
            system_prompt="Security instructions",
            user_prompt="Synthetic evidence",
        )


def test_investigation_timeout_fails_closed(unresponsive_ollama):
    result = run_agentic_investigation({
        "alert_type": "BRUTE_FORCE",
        "severity": "HIGH",
        "source_ip": "198.51.100.50",
    })

    assert result["status"] == "failed"
    assert result["tool_execution"] is None
    assert result["error"] == "Investigation failed: ReadTimeout"

    state = result["investigation_state"]

    assert state["tool_attempts"] == 0
    assert state["audit_log"][-2]["error_type"] == "ReadTimeout"
