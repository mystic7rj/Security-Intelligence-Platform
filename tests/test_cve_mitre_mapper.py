"""Tests for CVE ↔ MITRE mapper — keyword match, CWE match, no-match."""

import pytest

from mapping.normalizer import ThreatRecord
from mapping.cve_mitre_mapper import map_cve_to_mitre


# ---------------------------------------------------------------------------
# Technique fixtures
# ---------------------------------------------------------------------------

TECHNIQUES = [
    {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "description": (
            "Adversaries may abuse command and script interpreters to "
            "execute commands. These interfaces include CWE-78 OS command "
            "injection vulnerabilities and scripting frameworks."
        ),
        "tactic": ["execution"],
        "platforms": ["Windows", "Linux"],
    },
    {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "description": (
            "Adversaries may communicate using application layer protocols "
            "to avoid detection. Common protocols include HTTP, HTTPS, and DNS."
        ),
        "tactic": ["command-and-control"],
        "platforms": ["Windows", "Linux"],
    },
    {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "description": (
            "Adversaries may attempt to exploit vulnerabilities in internet-facing "
            "software. CWE-120 buffer overflow conditions allow remote code execution "
            "against web servers and network services."
        ),
        "tactic": ["initial-access"],
        "platforms": ["Windows", "Linux"],
    },
]


# ---------------------------------------------------------------------------
# CWE-match tests
# ---------------------------------------------------------------------------

class TestCWEMatch:
    def test_matches_by_cwe_id(self):
        """CVE tagged CWE-78 should match T1059 (which mentions CWE-78)."""
        record = ThreatRecord(
            source="NVD",
            record_id="CVE-2023-0001",
            description="OS command injection vulnerability",
            tags=["CWE-78"],
        )
        enriched = map_cve_to_mitre(record, TECHNIQUES)
        assert "T1059" in enriched.mitre_technique_ids

    def test_matches_cwe_120(self):
        """CVE tagged CWE-120 should match T1190."""
        record = ThreatRecord(
            source="NVD",
            record_id="CVE-2023-0002",
            description="Buffer overflow in server",
            tags=["CWE-120"],
        )
        enriched = map_cve_to_mitre(record, TECHNIQUES)
        assert "T1190" in enriched.mitre_technique_ids

    def test_cwe_case_insensitive(self):
        """Tags with different casing should still match."""
        record = ThreatRecord(
            source="NVD",
            record_id="CVE-2023-0003",
            description="injection flaw",
            tags=["cwe-78"],
        )
        enriched = map_cve_to_mitre(record, TECHNIQUES)
        assert "T1059" in enriched.mitre_technique_ids


# ---------------------------------------------------------------------------
# Keyword-match tests
# ---------------------------------------------------------------------------

class TestKeywordMatch:
    def test_keyword_overlap_matches(self):
        """CVE description sharing ≥3 keywords with technique should match."""
        record = ThreatRecord(
            source="NVD",
            record_id="CVE-2023-0010",
            description=(
                "Adversaries exploit vulnerabilities in internet-facing "
                "software allowing remote code execution against web servers "
                "and network services."
            ),
            tags=[],
        )
        enriched = map_cve_to_mitre(record, TECHNIQUES)
        # Should match T1190 based on shared keywords
        assert "T1190" in enriched.mitre_technique_ids

    def test_no_match_insufficient_overlap(self):
        """Too few shared keywords should not match."""
        record = ThreatRecord(
            source="NVD",
            record_id="CVE-2023-0011",
            description="A completely unrelated cryptographic weakness in TLS.",
            tags=[],
        )
        enriched = map_cve_to_mitre(record, TECHNIQUES)
        assert enriched.mitre_technique_ids == []


# ---------------------------------------------------------------------------
# No-match tests
# ---------------------------------------------------------------------------

class TestNoMatch:
    def test_empty_techniques_list(self):
        record = ThreatRecord(
            source="NVD",
            record_id="CVE-2023-0020",
            description="Something",
            tags=["CWE-999"],
        )
        enriched = map_cve_to_mitre(record, [])
        assert enriched.mitre_technique_ids == []

    def test_no_tags_no_description(self):
        record = ThreatRecord(
            source="NVD",
            record_id="CVE-2023-0021",
        )
        enriched = map_cve_to_mitre(record, TECHNIQUES)
        assert enriched.mitre_technique_ids == []

    def test_preserves_other_fields(self):
        """Mapper should not alter fields other than mitre_technique_ids."""
        record = ThreatRecord(
            source="NVD",
            record_id="CVE-2023-0030",
            title="Test CVE",
            description="injection flaw",
            severity_score=7.5,
            tags=["CWE-78"],
        )
        enriched = map_cve_to_mitre(record, TECHNIQUES)
        assert enriched.source == "NVD"
        assert enriched.record_id == "CVE-2023-0030"
        assert enriched.severity_score == 7.5
        assert enriched.title == "Test CVE"
