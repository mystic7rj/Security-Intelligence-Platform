"""Tests for translator fallback behavior and output model completeness."""

from llm.translator import ThreatTranslator, TranslationResult
from llm.client import ConfigurationError
from mapping.normalizer import ThreatRecord


def test_llm_unavailable_returns_fallback_translation(monkeypatch):
    monkeypatch.setattr(
        "llm.translator.LLMClient",
        lambda: (_ for _ in ()).throw(ConfigurationError("no llm")),
    )
    translator = ThreatTranslator()

    # No LLM configured -> deterministic offline fallback derived from the
    # record's own CVSS score (here a high score -> HIGH risk).
    result = translator.translate(
        ThreatRecord(record_id="r1", title="t", description="d", severity_score=8.5)
    )
    assert isinstance(result, TranslationResult)
    assert result.risk_level == "high"
    assert result.business_summary  # non-empty, usable summary
    assert result.recommended_actions  # actionable guidance present


def test_translation_result_has_required_fields(monkeypatch):
    class _MockClient:
        def complete_with_retry(self, system_prompt, user_prompt):
            return (
                '{"business_summary":"Business impact summary",'
                '"risk_level":"high",'
                '"recommended_actions":["Patch now"],'
                '"affected_systems":["Finance API"]}'
            )

    monkeypatch.setattr("llm.translator.LLMClient", lambda: _MockClient())
    monkeypatch.setattr("llm.translator.ThreatRetriever", lambda: type("R", (), {"get_context_for_llm": lambda self, q: "ctx"})())
    translator = ThreatTranslator()

    result = translator.translate(ThreatRecord(record_id="r2", title="x", description="y"))
    assert isinstance(result, TranslationResult)
    assert result.record_id == "r2"
    assert result.original_title == "x"
    assert result.risk_level in {"low", "medium", "high", "critical"}
    assert isinstance(result.recommended_actions, list)
    assert isinstance(result.affected_systems, list)

