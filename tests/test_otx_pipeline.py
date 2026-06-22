"""Tests for OTXPipeline — full extract→transform→load with mocked client."""

from unittest.mock import MagicMock

import pytest

from etl.otx_pipeline import OTXPipeline
from mapping.normalizer import ThreatRecord
from storage.threat_store import ThreatStore


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

SAMPLE_PULSES = [
    {
        "id": "pulse-001",
        "name": "Campaign Alpha",
        "description": "Tracking campaign alpha indicators.",
        "tags": ["malware"],
        "indicators": [{"id": "1"}, {"id": "2"}, {"id": "3"}],
        "created": "2026-01-10T00:00:00",
        "modified": "2026-01-12T00:00:00",
    },
    {
        "id": "pulse-002",
        "name": "Phishing Wave",
        "description": "Phishing indicators Q1 2026.",
        "tags": ["phishing", "credential-theft"],
        "indicators": [],
        "created": "2026-02-01T00:00:00",
        "modified": "2026-02-05T00:00:00",
    },
]


@pytest.fixture
def mock_client():
    client = MagicMock()
    client.get_subscribed_pulses.return_value = SAMPLE_PULSES
    return client


@pytest.fixture
def threat_store(tmp_path):
    return ThreatStore(base_dir=tmp_path)


@pytest.fixture
def pipeline(mock_client, threat_store):
    return OTXPipeline(
        otx_client=mock_client,
        threat_store=threat_store,
        pulse_limit=20,
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestExtract:
    def test_calls_client(self, pipeline, mock_client):
        result = pipeline.extract()
        mock_client.get_subscribed_pulses.assert_called_once_with(limit=20)
        assert len(result) == 2


class TestTransform:
    def test_produces_threat_records(self, pipeline):
        records = pipeline.transform(SAMPLE_PULSES)
        assert len(records) == 2
        assert all(isinstance(r, ThreatRecord) for r in records)
        assert records[0].record_id == "pulse-001"
        assert records[0].source == "OTX"
        assert records[1].title == "Phishing Wave"

    def test_skips_non_dicts(self, pipeline):
        mixed = [SAMPLE_PULSES[0], "bad", 42, None]
        records = pipeline.transform(mixed)
        assert len(records) == 1

    def test_empty_input(self, pipeline):
        assert pipeline.transform([]) == []


class TestLoad:
    def test_persists_records(self, pipeline, threat_store):
        records = pipeline.transform(SAMPLE_PULSES)
        pipeline.load(records)

        stored = threat_store.get_all()
        assert len(stored) == 2
        ids = {r.record_id for r in stored}
        assert "pulse-001" in ids
        assert "pulse-002" in ids

    def test_empty_skips(self, pipeline, threat_store):
        pipeline.load([])
        assert threat_store.get_all() == []


class TestFullRun:
    def test_extract_transform_load(self, pipeline, mock_client, threat_store):
        result = pipeline.run()

        mock_client.get_subscribed_pulses.assert_called_once()
        assert len(result) == 2
        assert all(isinstance(r, ThreatRecord) for r in result)

        stored = threat_store.get_all()
        assert len(stored) == 2
