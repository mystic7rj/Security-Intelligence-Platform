"""Tests for alert manager thresholds and caps."""

from correlation.alert_manager import AlertManager
from correlation.impact_analyzer import ImpactAssessment


def test_alerts_only_above_threshold():
    manager = AlertManager()
    assessments = [
        ImpactAssessment(
            group_id="g-low",
            impact_score=3.0,
            impact_level="low",
            affected_systems=["NVD"],
            blast_radius="isolated",
            recommended_priority=5,
            assessment_summary="low",
        ),
        ImpactAssessment(
            group_id="g-med",
            impact_score=4.0,
            impact_level="medium",
            affected_systems=["NVD"],
            blast_radius="moderate",
            recommended_priority=3,
            assessment_summary="medium",
        ),
    ]

    alerts = manager.create_alerts(assessments)
    assert len(alerts) == 1
    assert alerts[0].severity == "medium"


def test_cap_at_max_alerts_per_run():
    manager = AlertManager()
    assessments = [
        ImpactAssessment(
            group_id=f"g-{idx}",
            impact_score=8.0,
            impact_level="high",
            affected_systems=["OTX"],
            blast_radius="moderate",
            recommended_priority=2,
            assessment_summary="high",
        )
        for idx in range(60)
    ]

    alerts = manager.create_alerts(assessments)
    assert len(alerts) == 50

