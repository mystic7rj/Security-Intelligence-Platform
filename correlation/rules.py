"""Correlation rules and scoring engine."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from pydantic import BaseModel, Field

from config.settings import get_settings
from mapping.normalizer import ThreatRecord


class CorrelationRule(BaseModel):
    """Rule definition used by the correlation engine."""

    rule_id: str
    name: str
    description: str
    weight: float = Field(ge=0.0, le=1.0)
    conditions: list[str] = Field(default_factory=list)
    enabled: bool = True


def _safe_iso_datetime(value: str | None) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = f"{candidate[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _tokenize(text: str) -> set[str]:
    tokens = {
        token.strip(".,:;!?()[]{}\"'").lower()
        for token in text.split()
        if token and token.strip(".,:;!?()[]{}\"'").strip()
    }
    return {token for token in tokens if len(token) > 2}


class RuleEngine:
    """Applies correlation rules to a pair of threat records."""

    def __init__(self) -> None:
        settings = get_settings()
        self._window = timedelta(hours=settings.CORRELATION_WINDOW_HOURS)
        self._high_severity_threshold = settings.CORRELATION_HIGH_SEVERITY_THRESHOLD
        self._keyword_overlap_threshold = settings.CORRELATION_KEYWORD_OVERLAP_THRESHOLD
        self._rules: list[CorrelationRule] = [
            CorrelationRule(
                rule_id="same_mitre_technique",
                name="SAME_MITRE_TECHNIQUE",
                description="Records sharing MITRE technique IDs.",
                weight=settings.CORRELATION_RULE_WEIGHT_SAME_MITRE_TECHNIQUE,
                conditions=["mitre_technique_overlap > 0"],
                enabled=True,
            ),
            CorrelationRule(
                rule_id="same_source_high_severity",
                name="SAME_SOURCE_HIGH_SEVERITY",
                description="Multiple high-severity records from same source.",
                weight=settings.CORRELATION_RULE_WEIGHT_SAME_SOURCE_HIGH_SEVERITY,
                conditions=[
                    "same_source",
                    f"record_a.severity_score >= {self._high_severity_threshold}",
                    f"record_b.severity_score >= {self._high_severity_threshold}",
                ],
                enabled=True,
            ),
            CorrelationRule(
                rule_id="temporal_clustering",
                name="TEMPORAL_CLUSTERING",
                description="Records published within configured correlation window.",
                weight=settings.CORRELATION_RULE_WEIGHT_TEMPORAL_CLUSTERING,
                conditions=["published_date_delta <= correlation_window"],
                enabled=True,
            ),
            CorrelationRule(
                rule_id="keyword_overlap",
                name="KEYWORD_OVERLAP",
                description="High keyword overlap between descriptions.",
                weight=settings.CORRELATION_RULE_WEIGHT_KEYWORD_OVERLAP,
                conditions=[f"keyword_jaccard >= {self._keyword_overlap_threshold}"],
                enabled=True,
            ),
        ]

    def get_active_rules(self) -> list[CorrelationRule]:
        """Return all enabled rules."""
        return [rule for rule in self._rules if rule.enabled]

    def apply_rules(self, record_a: ThreatRecord, record_b: ThreatRecord) -> float:
        """Compute normalized correlation score in range [0, 1]."""
        active = self.get_active_rules()
        total_weight = sum(rule.weight for rule in active)
        if total_weight <= 0:
            return 0.0

        matched_weight = 0.0
        for rule in active:
            if self._matches(rule.name, record_a, record_b):
                matched_weight += rule.weight

        score = matched_weight / total_weight
        return max(0.0, min(score, 1.0))

    def _matches(
        self, rule_name: str, record_a: ThreatRecord, record_b: ThreatRecord
    ) -> bool:
        if rule_name == "SAME_MITRE_TECHNIQUE":
            mitre_a = set(record_a.mitre_technique_ids)
            mitre_b = set(record_b.mitre_technique_ids)
            return len(mitre_a.intersection(mitre_b)) > 0

        if rule_name == "SAME_SOURCE_HIGH_SEVERITY":
            same_source = (record_a.source or "").lower() == (record_b.source or "").lower()
            sev_a = float(record_a.severity_score or 0.0)
            sev_b = float(record_b.severity_score or 0.0)
            return (
                same_source
                and sev_a >= self._high_severity_threshold
                and sev_b >= self._high_severity_threshold
            )

        if rule_name == "TEMPORAL_CLUSTERING":
            date_a = _safe_iso_datetime(record_a.published_date)
            date_b = _safe_iso_datetime(record_b.published_date)
            if date_a is None or date_b is None:
                return False
            return abs(date_a - date_b) <= self._window

        if rule_name == "KEYWORD_OVERLAP":
            a_tokens = _tokenize(record_a.description or "")
            b_tokens = _tokenize(record_b.description or "")
            if not a_tokens or not b_tokens:
                return False
            overlap = len(a_tokens.intersection(b_tokens))
            union = len(a_tokens.union(b_tokens))
            if union == 0:
                return False
            return (overlap / union) >= self._keyword_overlap_threshold

        return False

