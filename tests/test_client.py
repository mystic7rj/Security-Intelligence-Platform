"""Tests for LLMClient retry behavior and missing-key configuration errors."""

import pytest

from llm.client import ConfigurationError, LLMClient


def test_empty_api_key_raises_configuration_error(monkeypatch):
    monkeypatch.setattr(
        "llm.client.get_settings",
        lambda: type(
            "S",
            (),
            {
                "LLM_API_KEY": "",
                "LLM_MODEL": "gpt-3.5-turbo",
                "LLM_MAX_TOKENS": 1000,
                "LLM_TEMPERATURE": 0.3,
                "LLM_BASE_URL": "https://api.openai.com/v1",
                "REQUEST_TIMEOUT": 30,
            },
        )(),
    )
    with pytest.raises(ConfigurationError):
        LLMClient()


def test_429_triggers_retry(monkeypatch):
    monkeypatch.setattr(
        "llm.client.get_settings",
        lambda: type(
            "S",
            (),
            {
                "LLM_API_KEY": "test-key",
                "LLM_MODEL": "gpt-3.5-turbo",
                "LLM_MAX_TOKENS": 1000,
                "LLM_TEMPERATURE": 0.3,
                "LLM_BASE_URL": "https://api.openai.com/v1",
                "REQUEST_TIMEOUT": 30,
            },
        )(),
    )

    client = LLMClient()
    call_count = {"n": 0}

    def _fake_request(system_prompt, user_prompt):
        call_count["n"] += 1
        if call_count["n"] == 1:
            raise RuntimeError("LLM rate limited (429).")
        return '{"business_summary":"ok","risk_level":"low","recommended_actions":[],"affected_systems":[]}'

    monkeypatch.setattr(client, "_request", _fake_request)
    monkeypatch.setattr("llm.client.time.sleep", lambda _x: None)

    result = client.complete_with_retry("sys", "usr", max_retries=2)
    assert "business_summary" in result
    assert call_count["n"] == 2

