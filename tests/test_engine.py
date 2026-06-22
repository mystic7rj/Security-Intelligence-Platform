"""Tests for correlation engine grouping behavior."""

from mapping.normalizer import ThreatRecord

from correlation.engine import CorrelationEngine


def test_group_size_never_one():
    engine = CorrelationEngine()
    records = [
        ThreatRecord(
            record_id="r1",
            source="NVD",
            description="Credential access and command execution observed.",
            severity_score=8.0,
            published_date="2026-03-25T10:00:00Z",
            mitre_technique_ids=["T1003"],
        ),
        ThreatRecord(
            record_id="r2",
            source="OTX",
            description="Command execution and credential access in enterprise host.",
            severity_score=7.9,
            published_date="2026-03-25T11:00:00Z",
            mitre_technique_ids=["T1003"],
        ),
        ThreatRecord(
            record_id="r3",
            source="ABUSEIPDB",
            description="Unrelated scanning activity.",
            severity_score=1.0,
            published_date="2026-01-01T00:00:00Z",
            mitre_technique_ids=[],
        ),
    ]

    groups = engine.correlate(records)
    assert all(len(group.records) > 1 for group in groups)


def test_correlation_score_range():
    engine = CorrelationEngine()
    records = [
        ThreatRecord(
            record_id="r1",
            source="NVD",
            description="Privilege escalation with script execution and persistence.",
            severity_score=8.3,
            published_date="2026-03-25T10:00:00Z",
            mitre_technique_ids=["T1068"],
        ),
        ThreatRecord(
            record_id="r2",
            source="NVD",
            description="Privilege escalation and script execution across hosts.",
            severity_score=8.1,
            published_date="2026-03-25T12:00:00Z",
            mitre_technique_ids=["T1068"],
        ),
    ]

    groups = engine.correlate(records)
    for group in groups:
        assert 0.0 <= group.correlation_score <= 1.0

