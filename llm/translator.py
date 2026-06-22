"""Threat translation into business-language outputs using RAG + LLM."""

from __future__ import annotations

from datetime import UTC, datetime
import json
import logging

from pydantic import BaseModel, Field

from llm.client import ConfigurationError, LLMClient
from llm.prompt_builder import PromptBuilder
from mapping.normalizer import ThreatRecord
from retrieval.threat_retriever import ThreatRetriever

logger = logging.getLogger(__name__)

_ALLOWED_RISK_LEVELS = {"low", "medium", "high", "critical"}


class TranslationResult(BaseModel):
    """Validated business-language translation output."""

    record_id: str = ""
    original_title: str = ""
    business_summary: str = ""
    risk_level: str = "medium"
    recommended_actions: list[str] = Field(default_factory=list)
    affected_systems: list[str] = Field(default_factory=list)
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class ThreatTranslator:
    """Translate technical threats into business-facing summaries."""

    def __init__(self) -> None:
        self._retriever = ThreatRetriever()
        self._builder = PromptBuilder()
        try:
            self._client = LLMClient()
        except ConfigurationError:
            self._client = None

    @staticmethod
    def _risk_from_score(score: float | None) -> str:
        """Map a CVSS base score (0-10) to a business risk level."""
        if score is None:
            return "medium"
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        return "low"

    def _fallback(self, record: ThreatRecord) -> TranslationResult:
        """Deterministic, offline translation used when no LLM is configured.

        Rather than a generic placeholder, this derives a real risk level
        from the record's CVSS score and produces a usable plain-language
        summary so the platform stays valuable without a paid LLM key.
        """
        risk = self._risk_from_score(getattr(record, "severity_score", None))
        description = str(getattr(record, "description", "") or "").strip()
        snippet = (description[:240] + "…") if len(description) > 240 else description
        title = str(record.title or record.record_id or "Unidentified threat")

        score = getattr(record, "severity_score", None)
        score_text = f" (CVSS {score})" if score is not None else ""
        summary = (
            f"{title}{score_text} is assessed as {risk.upper()} business risk. "
            f"{snippet}" if snippet else
            f"{title}{score_text} is assessed as {risk.upper()} business risk."
        )

        actions = ["Conduct analyst review and confirm exposure."]
        if risk in ("high", "critical"):
            actions = [
                "Prioritise remediation/patching for affected assets.",
                "Verify exposure and apply vendor mitigations immediately.",
                "Escalate to security leadership.",
            ]

        return TranslationResult(
            record_id=str(record.record_id or ""),
            original_title=str(record.title or ""),
            business_summary=summary,
            risk_level=risk,
            recommended_actions=actions,
            affected_systems=[],
        )

    def _safe_parse(self, text: str, record: ThreatRecord) -> TranslationResult:
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return self._fallback(record)
        if not isinstance(payload, dict):
            return self._fallback(record)

        risk = str(payload.get("risk_level", "medium")).lower().strip()
        if risk not in _ALLOWED_RISK_LEVELS:
            risk = "medium"

        actions_raw = payload.get("recommended_actions", [])
        systems_raw = payload.get("affected_systems", [])
        actions = [str(item) for item in actions_raw] if isinstance(actions_raw, list) else []
        systems = [str(item) for item in systems_raw] if isinstance(systems_raw, list) else []

        summary = str(payload.get("business_summary", "")).strip()
        if not summary:
            return self._fallback(record)

        return TranslationResult(
            record_id=str(record.record_id or ""),
            original_title=str(record.title or ""),
            business_summary=summary,
            risk_level=risk,
            recommended_actions=actions,
            affected_systems=systems,
        )

    def translate(self, record: ThreatRecord) -> TranslationResult:
        """Translate one threat record with validated result parsing."""
        if not isinstance(record, ThreatRecord):
            raise ValueError("record must be a ThreatRecord.")

        if self._client is None:
            return self._fallback(record)

        query = f"{record.title} {record.description}".strip()
        context = self._retriever.get_context_for_llm(query)
        prompts = self._builder.build_translation_prompt(record=record, context=context)

        try:
            raw = self._client.complete_with_retry(prompts["system"], prompts["user"])
            return self._safe_parse(raw, record)
        except Exception:
            logger.exception(
                "LLM translation failed for record_id=%s; using offline fallback.",
                record.record_id,
            )
            return self._fallback(record)

    def translate_batch(self, records: list[ThreatRecord]) -> list[TranslationResult]:
        """Translate list of threats, returning one result per valid record."""
        if not isinstance(records, list):
            raise ValueError("records must be a list of ThreatRecord instances.")
        results: list[TranslationResult] = []
        for record in records:
            if not isinstance(record, ThreatRecord):
                logger.warning("Skipping malformed record in translate_batch.")
                continue
            results.append(self.translate(record))
        return results

