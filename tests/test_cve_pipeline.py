"""Tests for the CVE ETL pipeline — focused on the transform step."""

import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from etl.cve_pipeline import CVEPipeline
from storage.local_store import LocalStore


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def store(tmp_path):
    return LocalStore(tmp_path)


@pytest.fixture
def mock_client():
    return MagicMock()


@pytest.fixture
def pipeline(mock_client, store):
    return CVEPipeline(
        nvd_client=mock_client,
        store=store,
        start_date=datetime(2023, 6, 1),
        end_date=datetime(2023, 6, 30),
    )


VALID_RECORDS = [
    {
        "id": "CVE-2023-0001",
        "description": "Test vuln A",
        "cvss_score": 9.8,
        "published_date": "2023-06-01T00:00:00",
        "references": ["https://example.com/a"],
    },
    {
        "id": "CVE-2023-0002",
        "description": "Test vuln B",
        "cvss_score": 4.3,
        "published_date": "2023-06-15T12:00:00",
        "references": [],
    },
]


# ---------------------------------------------------------------------------
# Transform tests
# ---------------------------------------------------------------------------


class TestTransform:
    def test_passes_valid_records(self, pipeline):
        result = pipeline.transform(VALID_RECORDS)
        assert len(result) == 2
        assert result[0]["id"] == "CVE-2023-0001"
        assert result[1]["cvss_score"] == 4.3

    def test_drops_records_without_id(self, pipeline):
        records = [
            {"id": "", "description": "no id"},
            {"description": "also missing id"},
            {"id": "CVE-2023-0003", "description": "valid"},
        ]
        result = pipeline.transform(records)
        assert len(result) == 1
        assert result[0]["id"] == "CVE-2023-0003"

    def test_drops_non_dict_records(self, pipeline):
        records = ["not-a-dict", 42, None, {"id": "CVE-2023-0004"}]
        result = pipeline.transform(records)
        assert len(result) == 1

    def test_coerces_cvss_score_to_float(self, pipeline):
        records = [{"id": "CVE-2023-0005", "cvss_score": "7.5"}]
        result = pipeline.transform(records)
        assert result[0]["cvss_score"] == 7.5

    def test_invalid_cvss_becomes_none(self, pipeline):
        records = [{"id": "CVE-2023-0006", "cvss_score": "not-a-number"}]
        result = pipeline.transform(records)
        assert result[0]["cvss_score"] is None

    def test_missing_fields_get_defaults(self, pipeline):
        records = [{"id": "CVE-2023-0007"}]
        result = pipeline.transform(records)
        r = result[0]
        assert r["description"] == ""
        assert r["cvss_score"] is None
        assert r["published_date"] == ""
        assert r["references"] == []

    def test_non_list_references_reset_to_empty(self, pipeline):
        records = [{"id": "CVE-2023-0008", "references": "not-a-list"}]
        result = pipeline.transform(records)
        assert result[0]["references"] == []

    def test_empty_input(self, pipeline):
        assert pipeline.transform([]) == []


class TestLoad:
    def test_saves_to_store(self, pipeline, store):
        data = [{"id": "CVE-2023-0001", "description": "x"}]
        pipeline.load(data)
        assert store.exists("cves_20230601_20230630.json")
        saved = store.load("cves_20230601_20230630.json")
        assert saved[0]["id"] == "CVE-2023-0001"

    def test_empty_data_skips_save(self, pipeline, store):
        pipeline.load([])
        assert not store.exists("cves_20230601_20230630.json")


class TestRunIntegration:
    def test_full_run(self, pipeline, mock_client, store):
        mock_client.fetch_cves.return_value = VALID_RECORDS
        result = pipeline.run()
        assert len(result) == 2
        assert store.exists("cves_20230601_20230630.json")
