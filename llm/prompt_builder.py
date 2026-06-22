"""Structured prompt construction utilities for translation/report tasks."""

from __future__ import annotations

from config.settings import get_settings
from mapping.normalizer import ThreatRecord


class PromptBuilder:
    """Builds pure string prompts for LLM workflows (no network calls)."""

    def __init__(self) -> None:
        self._settings = get_settings()

    def _context_block(self, context: str) -> str:
        clean = context if isinstance(context, str) else ""
        return f"RAG CONTEXT:\n{clean.strip() if clean.strip() else 'No additional context.'}"

    def build_translation_prompt(self, record: ThreatRecord, context: str) -> dict[str, str]:
        """Build translation prompt for one threat record."""
        user = (
            f"{self._context_block(context)}\n\n"
            "TASK:\n"
            "Translate this technical threat into business language and return JSON with keys: "
            "business_summary, risk_level, recommended_actions, affected_systems.\n\n"
            f"RECORD_ID: {record.record_id}\n"
            f"TITLE: {record.title}\n"
            f"DESCRIPTION: {record.description}\n"
            f"SEVERITY_SCORE: {record.severity_score}\n"
            f"TAGS: {', '.join(record.tags)}"
        )
        return {"system": self._settings.LLM_SYSTEM_PROMPT, "user": user}

    def build_report_prompt(self, records: list[ThreatRecord], context: str) -> dict[str, str]:
        """Build report-generation prompt across multiple records."""
        lines: list[str] = []
        for idx, record in enumerate(records, start=1):
            lines.append(
                f"[{idx}] ID={record.record_id} TITLE={record.title} "
                f"SEVERITY={record.severity_score} DESC={record.description}"
            )
        user = (
            f"{self._context_block(context)}\n\n"
            "TASK:\n"
            "Create an executive threat report. Summarize key risks, business impact, and priority actions.\n\n"
            "RECORDS:\n"
            f"{chr(10).join(lines) if lines else 'No records provided.'}"
        )
        return {"system": self._settings.LLM_SYSTEM_PROMPT, "user": user}

    def build_impact_prompt(self, record: ThreatRecord, business_context: str) -> dict[str, str]:
        """Build targeted business impact prompt for one record."""
        user = (
            f"{self._context_block(business_context)}\n\n"
            "TASK:\n"
            "Assess business impact and provide concise executive guidance.\n\n"
            f"RECORD_ID: {record.record_id}\n"
            f"TITLE: {record.title}\n"
            f"DESCRIPTION: {record.description}\n"
            f"TAGS: {', '.join(record.tags)}"
        )
        return {"system": self._settings.LLM_SYSTEM_PROMPT, "user": user}

