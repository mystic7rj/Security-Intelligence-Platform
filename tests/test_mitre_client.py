"""Tests for MitreClient — cache loading and technique lookup."""

import json
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock
import hashlib

import pytest

from ingestion.mitre_client import MitreClient


# ---------------------------------------------------------------------------
# Sample data
# ---------------------------------------------------------------------------

SAMPLE_TECHNIQUES = [
    {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "description": "Adversaries may abuse command and script interpreters.",
        "tactic": ["execution"],
        "detection": "Monitor command-line arguments.",
        "platforms": ["Windows", "Linux", "macOS"],
    },
    {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "description": "Adversaries may communicate using application layer protocols.",
        "tactic": ["command-and-control"],
        "detection": "Analyze network data for uncommon flows.",
        "platforms": ["Windows", "Linux"],
    },
]

SAMPLE_TACTICS = [
    {
        "id": "TA0002",
        "name": "Execution",
        "description": "The adversary is trying to run malicious code.",
        "short_name": "execution",
    },
]


def _build_cache(techniques=None, tactics=None):
    """Create a valid cache dict with correct checksum."""
    techs = techniques if techniques is not None else SAMPLE_TECHNIQUES
    tacts = tactics if tactics is not None else SAMPLE_TACTICS
    payload = json.dumps({"techniques": techs, "tactics": tacts}, sort_keys=True)
    checksum = hashlib.sha256(payload.encode()).hexdigest()
    return {"techniques": techs, "tactics": tacts, "checksum": checksum}


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestCacheLoad:
    """Verify that MitreClient loads from cache when file exists."""

    def test_loads_from_valid_cache(self, tmp_path):
        cache_data = _build_cache()
        cache_file = tmp_path / "mitre_cache.json"
        cache_file.write_text(json.dumps(cache_data), encoding="utf-8")

        client = MitreClient(cache_dir=tmp_path)
        techniques = client.get_all_techniques()

        assert len(techniques) == 2
        assert techniques[0]["id"] == "T1059"

    def test_rejects_corrupt_cache(self, tmp_path):
        cache_file = tmp_path / "mitre_cache.json"
        cache_file.write_text("not-valid-json", encoding="utf-8")

        client = MitreClient(cache_dir=tmp_path)
        # Should attempt to re-fetch — we mock _fetch_and_cache
        with patch.object(client, "_fetch_and_cache") as mock_fetch:
            mock_fetch.side_effect = lambda: setattr(client, "_techniques", SAMPLE_TECHNIQUES) or setattr(client, "_tactics", SAMPLE_TACTICS)
            techniques = client.get_all_techniques()

        mock_fetch.assert_called_once()

    def test_rejects_cache_bad_checksum(self, tmp_path):
        cache_data = _build_cache()
        cache_data["checksum"] = "bad_checksum"
        cache_file = tmp_path / "mitre_cache.json"
        cache_file.write_text(json.dumps(cache_data), encoding="utf-8")

        client = MitreClient(cache_dir=tmp_path)
        with patch.object(client, "_fetch_and_cache") as mock_fetch:
            mock_fetch.side_effect = lambda: setattr(client, "_techniques", SAMPLE_TECHNIQUES) or setattr(client, "_tactics", SAMPLE_TACTICS)
            client.get_all_techniques()

        mock_fetch.assert_called_once()


class TestGetTechniqueById:
    """Verify single-technique lookup returns correct fields."""

    def test_returns_matching_technique(self, tmp_path):
        cache_data = _build_cache()
        (tmp_path / "mitre_cache.json").write_text(
            json.dumps(cache_data), encoding="utf-8"
        )

        client = MitreClient(cache_dir=tmp_path)
        tech = client.get_technique_by_id("T1059")

        assert tech is not None
        assert tech["id"] == "T1059"
        assert tech["name"] == "Command and Scripting Interpreter"
        assert "execution" in tech["tactic"]
        assert "Windows" in tech["platforms"]

    def test_returns_none_for_missing_id(self, tmp_path):
        cache_data = _build_cache()
        (tmp_path / "mitre_cache.json").write_text(
            json.dumps(cache_data), encoding="utf-8"
        )

        client = MitreClient(cache_dir=tmp_path)
        assert client.get_technique_by_id("T9999") is None

    def test_case_insensitive_lookup(self, tmp_path):
        cache_data = _build_cache()
        (tmp_path / "mitre_cache.json").write_text(
            json.dumps(cache_data), encoding="utf-8"
        )

        client = MitreClient(cache_dir=tmp_path)
        assert client.get_technique_by_id("t1059") is not None


class TestGetTactics:
    def test_returns_tactics(self, tmp_path):
        cache_data = _build_cache()
        (tmp_path / "mitre_cache.json").write_text(
            json.dumps(cache_data), encoding="utf-8"
        )

        client = MitreClient(cache_dir=tmp_path)
        tactics = client.get_tactics()
        assert len(tactics) == 1
        assert tactics[0]["id"] == "TA0002"
