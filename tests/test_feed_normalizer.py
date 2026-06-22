"""Tests for feed_normalizer — severity mapping and safe defaults."""

import pytest

from mapping.feed_normalizer import otx_to_threat_record, abuseipdb_to_threat_record


# ---------------------------------------------------------------------------
# OTX → ThreatRecord
# ---------------------------------------------------------------------------


class TestOTXToThreatRecord:
    def test_full_pulse(self):
        pulse = {
            "id": "pulse-001",
            "name": "Malware Campaign",
            "description": "Tracks malware indicators.",
            "tags": ["malware", "apt"],
            "indicators": [{"id": str(i)} for i in range(25)],
            "created": "2026-01-10T00:00:00",
        }
        rec = otx_to_threat_record(pulse)
        assert rec.source == "OTX"
        assert rec.record_id == "pulse-001"
        assert rec.title == "Malware Campaign"
        assert rec.severity_score == 2.5  # 25 indicators → 25/10
        assert "malware" in rec.tags
        assert rec.published_date == "2026-01-10T00:00:00"

    def test_severity_caps_at_10(self):
        pulse = {
            "id": "pulse-002",
            "indicators": [{"id": str(i)} for i in range(200)],
        }
        rec = otx_to_threat_record(pulse)
        assert rec.severity_score == 10.0

    def test_zero_indicators(self):
        pulse = {"id": "pulse-003", "indicators": []}
        rec = otx_to_threat_record(pulse)
        assert rec.severity_score == 0.0

    def test_missing_optional_fields(self):
        pulse = {"id": "pulse-004"}
        rec = otx_to_threat_record(pulse)
        assert rec.record_id == "pulse-004"
        assert rec.title == ""
        assert rec.description == ""
        assert rec.tags == []
        assert rec.severity_score == 0.0
        assert rec.published_date is None

    def test_empty_dict(self):
        rec = otx_to_threat_record({})
        assert rec.source == "OTX"
        assert rec.record_id == ""

    def test_non_dict_input(self):
        rec = otx_to_threat_record("bad")  # type: ignore[arg-type]
        assert rec.source == "OTX"
        assert rec.record_id == ""


# ---------------------------------------------------------------------------
# AbuseIPDB → ThreatRecord
# ---------------------------------------------------------------------------


class TestAbuseIPDBToThreatRecord:
    def test_full_report(self):
        report = {
            "ipAddress": "1.2.3.4",
            "abuseConfidenceScore": 80,
            "countryCode": "CN",
            "lastReportedAt": "2026-03-01T00:00:00",
        }
        rec = abuseipdb_to_threat_record(report)
        assert rec.source == "AbuseIPDB"
        assert rec.record_id == "1.2.3.4"
        assert rec.severity_score == 8.0  # 80 / 10
        assert "1.2.3.4" in rec.tags
        assert "CN" in rec.tags
        assert rec.published_date == "2026-03-01T00:00:00"

    def test_severity_100(self):
        report = {"ipAddress": "5.6.7.8", "abuseConfidenceScore": 100}
        rec = abuseipdb_to_threat_record(report)
        assert rec.severity_score == 10.0

    def test_severity_zero(self):
        report = {"ipAddress": "10.0.0.1", "abuseConfidenceScore": 0}
        rec = abuseipdb_to_threat_record(report)
        assert rec.severity_score == 0.0

    def test_severity_clamps_above_100(self):
        report = {"ipAddress": "10.0.0.2", "abuseConfidenceScore": 150}
        rec = abuseipdb_to_threat_record(report)
        assert rec.severity_score == 10.0

    def test_missing_optional_fields(self):
        report = {"ipAddress": "192.168.1.1"}
        rec = abuseipdb_to_threat_record(report)
        assert rec.record_id == "192.168.1.1"
        assert rec.severity_score == 0.0
        assert rec.published_date is None

    def test_empty_dict(self):
        rec = abuseipdb_to_threat_record({})
        assert rec.source == "AbuseIPDB"
        assert rec.record_id == ""

    def test_non_dict_input(self):
        rec = abuseipdb_to_threat_record(42)  # type: ignore[arg-type]
        assert rec.source == "AbuseIPDB"

    def test_invalid_confidence_type(self):
        report = {"ipAddress": "1.1.1.1", "abuseConfidenceScore": "bad"}
        rec = abuseipdb_to_threat_record(report)
        assert rec.severity_score == 0.0
