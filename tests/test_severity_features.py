"""Unit tests for severity/source feature extraction."""

from datetime import UTC, datetime, timedelta

from mapping.normalizer import ThreatRecord

from features.severity_features import extract_severity_features


def test_source_encoding_otx():
    record = ThreatRecord(source="OTX")
    features = extract_severity_features(record)
    assert features["source_encoded"] == 1


def test_is_recent_true_for_last_90_days():
    recent_date = (datetime.now(UTC) - timedelta(days=10)).isoformat()
    record = ThreatRecord(published_date=recent_date)
    features = extract_severity_features(record)
    assert features["is_recent"] == 1


def test_severity_normalization():
    record = ThreatRecord(severity_score=7.5)
    features = extract_severity_features(record)
    assert features["severity_score"] == 0.75
    assert features["has_severity"] == 1

