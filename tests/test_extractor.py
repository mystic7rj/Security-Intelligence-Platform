"""Tests for top-level ThreatRecord feature extraction."""

from mapping.normalizer import ThreatRecord

from features.extractor import extract_features


def test_missing_fields_default_to_zero():
    record = ThreatRecord()
    features = extract_features(record)
    assert features
    assert all(value == 0 for value in features.values())


def test_output_is_all_numeric():
    record = ThreatRecord(
        source="NVD",
        description="CVE-2026-0001 affects host 192.0.2.1 see https://example.com",
        severity_score=9.0,
        tags=["cwe", "rce"],
        mitre_technique_ids=["T1059"],
    )
    features = extract_features(record)
    assert all(isinstance(value, (int, float)) for value in features.values())

