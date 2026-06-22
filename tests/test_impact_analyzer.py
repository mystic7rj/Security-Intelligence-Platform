"""Tests for impact analyzer scoring and blast radius."""

from mapping.normalizer import ThreatRecord

from correlation.engine import CorrelatedGroup
from correlation.impact_analyzer import ImpactAnalyzer


def test_impact_formula():
    analyzer = ImpactAnalyzer()
    group = CorrelatedGroup(
        group_id="g1",
        records=[
            ThreatRecord(record_id="r1", description="a", severity_score=6.0, mitre_technique_ids=["T1"]),
            ThreatRecord(record_id="r2", description="b", severity_score=8.0, mitre_technique_ids=["T2"]),
        ],
        correlation_score=0.8,
        primary_technique="T1",
        group_summary="summary",
        created_at="2026-03-26T00:00:00Z",
    )

    assessment = analyzer.analyze(group)
    # base = (6+8)/2 = 7; multiplier = 1 + 0.1*2 = 1.2 => 8.4
    assert assessment.impact_score == 8.4


def test_blast_radius_assignment():
    analyzer = ImpactAnalyzer()
    isolated_group = CorrelatedGroup(
        group_id="g2",
        records=[ThreatRecord(record_id="r1", description="a", severity_score=2.0)],
        correlation_score=0.7,
        primary_technique="unknown",
        group_summary="summary",
        created_at="2026-03-26T00:00:00Z",
    )
    widespread_group = CorrelatedGroup(
        group_id="g3",
        records=[
            ThreatRecord(record_id=f"r{i}", description="x", severity_score=3.0)
            for i in range(1, 6)
        ],
        correlation_score=0.7,
        primary_technique="unknown",
        group_summary="summary",
        created_at="2026-03-26T00:00:00Z",
    )

    isolated = analyzer.analyze(isolated_group)
    widespread = analyzer.analyze(widespread_group)
    assert isolated.blast_radius == "isolated"
    assert widespread.blast_radius == "widespread"

