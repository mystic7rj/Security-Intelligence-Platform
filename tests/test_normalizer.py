"""Tests for the normalizer — ThreatRecord model and factory functions."""

import pytest

from mapping.normalizer import ThreatRecord, cve_to_threat_record, mitre_to_threat_record


# ---------------------------------------------------------------------------
# ThreatRecord defaults
# ---------------------------------------------------------------------------

class TestThreatRecordDefaults:
    def test_all_defaults(self):
        rec = ThreatRecord()
        assert rec.source == ""
        assert rec.record_id == ""
        assert rec.title == ""
        assert rec.description == ""
        assert rec.severity_score is None
        assert rec.published_date is None
        assert rec.tags == []
        assert rec.mitre_technique_ids == []


# ---------------------------------------------------------------------------
# cve_to_threat_record
# ---------------------------------------------------------------------------

class TestCveToThreatRecord:
    def test_full_cve(self):
        raw = {
            "id": "CVE-2023-0001",
            "description": "Buffer overflow vulnerability (CWE-120)",
            "cvss_score": 9.8,
            "published_date": "2023-06-01T00:00:00",
            "references": ["https://example.com/advisory"],
        }
        rec = cve_to_threat_record(raw)
        assert rec.source == "NVD"
        assert rec.record_id == "CVE-2023-0001"
        assert rec.severity_score == 9.8
        assert rec.published_date == "2023-06-01T00:00:00"
        assert "CWE-120" in rec.tags

    def test_missing_optional_fields(self):
        raw = {"id": "CVE-2023-0002"}
        rec = cve_to_threat_record(raw)
        assert rec.record_id == "CVE-2023-0002"
        assert rec.description == ""
        assert rec.severity_score is None
        assert rec.tags == []

    def test_empty_dict(self):
        rec = cve_to_threat_record({})
        assert rec.source == "NVD"
        assert rec.record_id == ""
        assert rec.severity_score is None

    def test_non_dict_input(self):
        rec = cve_to_threat_record("not-a-dict")  # type: ignore[arg-type]
        assert rec.source == "NVD"
        assert rec.record_id == ""

    def test_invalid_cvss_becomes_none(self):
        raw = {"id": "CVE-2023-0003", "cvss_score": "bad"}
        rec = cve_to_threat_record(raw)
        assert rec.severity_score is None

    def test_cwe_from_references(self):
        raw = {
            "id": "CVE-2023-0004",
            "description": "Some vuln",
            "references": ["https://cwe.mitre.org/data/definitions/CWE-79.html"],
        }
        rec = cve_to_threat_record(raw)
        assert "CWE-79" in rec.tags


# ---------------------------------------------------------------------------
# mitre_to_threat_record
# ---------------------------------------------------------------------------

class TestMitreToThreatRecord:
    def test_full_technique(self):
        raw = {
            "id": "T1059",
            "name": "Command and Scripting Interpreter",
            "description": "Adversaries may abuse interpreters.",
            "tactic": ["execution"],
            "platforms": ["Windows", "Linux"],
            "detection": "Monitor processes.",
        }
        rec = mitre_to_threat_record(raw)
        assert rec.source == "MITRE"
        assert rec.record_id == "T1059"
        assert rec.title == "Command and Scripting Interpreter"
        assert "execution" in rec.tags
        assert "Windows" in rec.tags
        assert "T1059" in rec.mitre_technique_ids

    def test_missing_optional_fields(self):
        raw = {"id": "T1071"}
        rec = mitre_to_threat_record(raw)
        assert rec.record_id == "T1071"
        assert rec.title == ""
        assert rec.description == ""
        assert rec.severity_score is None
        assert rec.published_date is None

    def test_empty_dict(self):
        rec = mitre_to_threat_record({})
        assert rec.source == "MITRE"
        assert rec.record_id == ""
        assert rec.mitre_technique_ids == []

    def test_non_dict_input(self):
        rec = mitre_to_threat_record(42)  # type: ignore[arg-type]
        assert rec.source == "MITRE"

    def test_string_tactic_handled(self):
        raw = {"id": "T1059", "tactic": "execution"}
        rec = mitre_to_threat_record(raw)
        assert "execution" in rec.tags
