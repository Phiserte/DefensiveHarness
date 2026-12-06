"""Gemini via the OpenAI-compatible endpoint: thought signatures and error format."""

import pytest

from harness.models.openrouter import (
    ModelProfile,
    OpenRouterProvider,
    OpenRouterSettings,
    _error_from_status,
    _message_to_wire,
    _parse_tool_call,
)
from harness.models.provider import ChatMessage, ConfigError
from harness.runtime.graph import dict_to_msg, msg_to_dict

SIG = {"google": {"thought_signature": "abc123"}}


def test_thought_signature_survives_state_and_is_sent_back():
    call = _parse_tool_call({"id": "c1", "type": "function", "extra_content": SIG,
                             "function": {"name": "get_event", "arguments": '{"event_id": "e"}'}}, 0)
    assert call.extra == SIG
    # through the checkpointed state (plain dicts) and back
    msg = dict_to_msg(msg_to_dict(ChatMessage(role="assistant", content=None, tool_calls=[call])))
    wire = _message_to_wire(msg)
    assert wire["tool_calls"][0]["extra_content"] == SIG


def test_no_extra_content_for_openrouter_calls():
    call = _parse_tool_call({"id": "c1", "function": {"name": "x", "arguments": "{}"}}, 0)
    wire = _message_to_wire(ChatMessage(role="assistant", content=None, tool_calls=[call]))
    assert "extra_content" not in wire["tool_calls"][0]


def test_gemini_error_list_is_parsed():
    err = _error_from_status(429, [{"error": {"code": 429, "message": "quota exceeded",
                                              "status": "RESOURCE_EXHAUSTED"}}])
    assert "quota exceeded" in str(err) and err.retryable and err.error_type == "RESOURCE_EXHAUSTED"


def test_gemini_settings_rules():
    with pytest.raises(ConfigError, match="require_free"):
        OpenRouterSettings(provider="gemini", require_free=True)
    s = OpenRouterSettings(provider="gemini", require_free=False,
                           base_url="https://generativelanguage.googleapis.com/v1beta/openai")
    with pytest.raises(ConfigError, match="fallbacks"):
        OpenRouterProvider(ModelProfile("p", "gemini-3.5-flash-lite", fallbacks=("x",)), s)
    p = OpenRouterProvider(ModelProfile("p", "gemini-3.5-flash-lite"), s)
    assert p.name == "gemini:p"


def test_gemini_headers_have_no_openrouter_extras(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "k")
    s = OpenRouterSettings(provider="gemini", require_free=False)
    h = OpenRouterProvider(ModelProfile("p", "gemini-3.5-flash-lite"), s)._headers()
    assert set(h) == {"Authorization", "Content-Type"}
