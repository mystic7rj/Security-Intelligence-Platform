"""Core threat correlation engine."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from uuid import uuid4

from pydantic import BaseModel, Field

from config.settings import get_settings
from correlation.rules import RuleEngine
from mapping.normalizer import ThreatRecord

logger = logging.getLogger(__name__)


class CorrelatedGroup(BaseModel):
    """A correlated group of related threat records."""

    group_id: str
    records: list[ThreatRecord] = Field(default_factory=list)
    correlation_score: float = Field(ge=0.0, le=1.0)
    primary_technique: str
    group_summary: str
    created_at: str


class CorrelationEngine:
    """Groups related threat records based on configurable rule scores."""

    def __init__(self, rule_engine: RuleEngine | None = None) -> None:
        self._settings = get_settings()
        self._rule_engine = rule_engine or RuleEngine()

    def correlate(self, records: list[ThreatRecord]) -> list[CorrelatedGroup]:
        """Correlate records into groups above configured minimum score."""
        valid_records = [rec for rec in records if self._is_valid_record(rec)]
        processed_ids: set[str] = set()
        groups: list[CorrelatedGroup] = []

        for record in valid_records:
            if record.record_id in processed_ids:
                continue

            related = self.find_related(record, valid_records)
            candidate_records: list[ThreatRecord] = [record] + [
                rel for rel in related if rel.record_id != record.record_id
            ]

            unique: dict[str, ThreatRecord] = {
                rec.record_id: rec.model_copy(deep=True) for rec in candidate_records
            }
            grouped_records = list(unique.values())
            if len(grouped_records) <= 1:
                continue

            score = self._group_score(grouped_records)
            if score < self._settings.CORRELATION_MIN_SCORE:
                continue

            groups.append(
                CorrelatedGroup(
                    group_id=f"group-{uuid4().hex[:10]}",
                    records=grouped_records,
                    correlation_score=score,
                    primary_technique=self._primary_technique(grouped_records),
                    group_summary=self._build_summary(grouped_records, score),
                    created_at=datetime.now(UTC).isoformat(),
                )
            )
            processed_ids.update(unique.keys())

        logger.info("Correlation complete: groups=%d sizes=%s", len(groups), [len(g.records) for g in groups])
        return groups

    def find_related(
        self, record: ThreatRecord, all_records: list[ThreatRecord]
    ) -> list[ThreatRecord]:
        """Find records related to the input record by rule score threshold."""
        related: list[ThreatRecord] = []
        for candidate in all_records:
            if candidate.record_id == record.record_id:
                continue
            if not self._is_valid_record(candidate):
                continue
            score = self._rule_engine.apply_rules(record, candidate)
            if score >= self._settings.CORRELATION_MIN_SCORE:
                related.append(candidate)
        return related

    def _is_valid_record(self, record: ThreatRecord) -> bool:
        if not record.record_id:
            logger.warning("Skipping malformed record without record_id.")
            return False
        if not record.description:
            logger.warning("Skipping malformed record %s without description.", record.record_id)
            return False
        return True

    def _group_score(self, records: list[ThreatRecord]) -> float:
        if len(records) < 2:
            return 0.0
        pair_scores: list[float] = []
        for idx, record in enumerate(records):
            for jdx in range(idx + 1, len(records)):
                pair_scores.append(self._rule_engine.apply_rules(record, records[jdx]))
        if not pair_scores:
            return 0.0
        score = sum(pair_scores) / len(pair_scores)
        return max(0.0, min(score, 1.0))

    def _primary_technique(self, records: list[ThreatRecord]) -> str:
        counts: dict[str, int] = {}
        for rec in records:
            for tech in rec.mitre_technique_ids:
                counts[tech] = counts.get(tech, 0) + 1
        if not counts:
            return "unknown"
        return max(counts, key=counts.get)

    def _build_summary(self, records: list[ThreatRecord], score: float) -> str:
        sources = sorted({rec.source for rec in records if rec.source})
        source_text = ", ".join(sources) if sources else "unknown sources"
        return (
            f"Correlated {len(records)} records from {source_text} "
            f"with score {score:.2f}."
        )

