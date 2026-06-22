"""Business impact scoring for correlated threat groups."""

from __future__ import annotations

from pydantic import BaseModel, Field

from config.settings import get_settings
from correlation.engine import CorrelatedGroup


class ImpactAssessment(BaseModel):
    """Business impact assessment for a correlated group."""

    group_id: str
    impact_score: float = Field(ge=0.0, le=10.0)
    impact_level: str
    affected_systems: list[str] = Field(default_factory=list)
    blast_radius: str
    recommended_priority: int = Field(ge=1, le=5)
    assessment_summary: str


class ImpactAnalyzer:
    """Computes impact assessments from correlated groups."""

    def __init__(self) -> None:
        self._settings = get_settings()

    def analyze(self, group: CorrelatedGroup) -> ImpactAssessment:
        """Analyze a single correlated group."""
        severities = [float(rec.severity_score or 0.0) for rec in group.records]
        base = (sum(severities) / len(severities)) if severities else 0.0

        mitre_ids = {
            tech_id
            for rec in group.records
            for tech_id in rec.mitre_technique_ids
            if tech_id
        }
        multiplier = 1 + (0.1 * len(mitre_ids))
        final_score = min(base * multiplier, 10.0)

        impact_level = self._impact_level(final_score)
        blast_radius = self._blast_radius(len(group.records))
        priority = self._priority_from_level(impact_level)
        affected = sorted({rec.source for rec in group.records if rec.source})
        if not affected:
            affected = ["unknown"]

        summary = (
            f"Group {group.group_id} assessed as {impact_level} impact "
            f"(score={final_score:.2f}, radius={blast_radius})."
        )

        return ImpactAssessment(
            group_id=group.group_id,
            impact_score=final_score,
            impact_level=impact_level,
            affected_systems=affected,
            blast_radius=blast_radius,
            recommended_priority=priority,
            assessment_summary=summary,
        )

    def analyze_all(self, groups: list[CorrelatedGroup]) -> list[ImpactAssessment]:
        """Analyze all correlated groups."""
        return [self.analyze(group) for group in groups]

    def _impact_level(self, score: float) -> str:
        if score >= self._settings.IMPACT_CRITICAL_THRESHOLD:
            return "critical"
        if score >= self._settings.IMPACT_HIGH_THRESHOLD:
            return "high"
        if score >= self._settings.IMPACT_MEDIUM_THRESHOLD:
            return "medium"
        return "low"

    def _blast_radius(self, count: int) -> str:
        if count >= self._settings.BLAST_RADIUS_CRITICAL_MIN_RECORDS:
            return "critical"
        if count >= self._settings.BLAST_RADIUS_WIDESPREAD_MIN_RECORDS:
            return "widespread"
        if count >= self._settings.BLAST_RADIUS_MODERATE_MIN_RECORDS:
            return "moderate"
        return "isolated"

    @staticmethod
    def _priority_from_level(level: str) -> int:
        mapping = {
            "critical": 1,
            "high": 2,
            "medium": 3,
            "low": 5,
        }
        return mapping.get(level, 5)

