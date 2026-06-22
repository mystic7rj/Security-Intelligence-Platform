"""Tests for correlation rules and scoring behavior."""

from mapping.normalizer import ThreatRecord

from correlation.rules import RuleEngine


def test_same_mitre_scores_higher_than_keyword_overlap():
    engine = RuleEngine()

    record_a = ThreatRecord(
        record_id="a",
        source="NVD",
        description="Ransomware execution over lateral movement in windows domain.",
        severity_score=8.0,
        published_date="2026-03-25T10:00:00Z",
        mitre_technique_ids=["T1059"],
    )
    record_b = ThreatRecord(
        record_id="b",
        source="OTX",
        description="Ransomware campaign with windows persistence and credential theft.",
        severity_score=7.5,
        published_date="2026-03-25T11:00:00Z",
        mitre_technique_ids=["T1059"],
    )
    record_c = ThreatRecord(
        record_id="c",
        source="OTX",
        description="Ransomware campaign with windows persistence and credential theft.",
        severity_score=2.0,
        published_date="2026-03-25T11:00:00Z",
        mitre_technique_ids=[],
    )

    mitre_score = engine.apply_rules(record_a, record_b)
    keyword_score = engine.apply_rules(record_a, record_c)
    assert mitre_score > keyword_score


def test_disabled_rule_not_applied():
    engine = RuleEngine()
    for rule in engine._rules:  # noqa: SLF001 - validated behavior test
        if rule.name == "SAME_MITRE_TECHNIQUE":
            rule.enabled = False

    record_a = ThreatRecord(
        record_id="a",
        source="NVD",
        description="Command execution via script interpreter.",
        mitre_technique_ids=["T1059"],
    )
    record_b = ThreatRecord(
        record_id="b",
        source="MITRE",
        description="Script interpreter abuse for command execution.",
        mitre_technique_ids=["T1059"],
    )

    score = engine.apply_rules(record_a, record_b)
    assert 0.0 <= score < 1.0

