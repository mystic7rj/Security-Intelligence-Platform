"""Integration tests for the ingestion pipeline.

Tests the full flow: NVD client (mocked) -> ETL -> normalizer -> ThreatStore.
Uses temporary directories and cleans up after tests.
"""

from __future__ import annotations

import shutil
import tempfile
from datetime import datetime, timedelta, UTC
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from etl.cve_pipeline import CVEPipeline
from mapping.normalizer import ThreatRecord, cve_to_threat_record
from storage.local_store import LocalStore
from storage.threat_store import ThreatStore


class TestIngestionPipelineIntegration:
    """Integration tests for the full ingestion pipeline."""

    @pytest.fixture(autouse=True)
    def setup_tmp_dirs(self) -> None:
        """Create temporary directories and clean up after test."""
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="test_ingestion_"))
        self.data_dir = self.tmp_dir / "data"
        self.raw_dir = self.data_dir / "raw"
        self.raw_dir.mkdir(parents=True)
        yield
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    @pytest.fixture
    def mock_nvd_client(self) -> MagicMock:
        """Create a mock NVD client."""
        client = MagicMock()
        client.fetch_cves.return_value = [
            {
                "id": "CVE-2023-12345",
                "description": "Remote code execution vulnerability in CWE-79 injection.",
                "cvss_score": 9.8,
                "published_date": "2023-06-01T00:00:00",
                "references": ["https://example.com/advisory"],
            },
            {
                "id": "CVE-2023-12346",
                "description": "SQL injection vulnerability affecting database systems.",
                "cvss_score": 7.5,
                "published_date": "2023-06-02T12:00:00",
                "references": ["https://example.com/sql-vuln"],
            },
            {
                "id": "CVE-2023-12347",
                "description": "Cross-site scripting vulnerability CWE-79.",
                "cvss_score": 5.4,
                "published_date": "2023-06-03T08:00:00",
                "references": [],
            },
        ]
        return client

    @pytest.fixture
    def local_store(self) -> LocalStore:
        """Create a LocalStore with temporary directory."""
        return LocalStore(self.raw_dir)

    @pytest.fixture
    def threat_store(self) -> ThreatStore:
        """Create a ThreatStore with temporary directory."""
        return ThreatStore(base_dir=self.raw_dir)

    def test_full_ingestion_flow_saves_threat_records(
        self,
        mock_nvd_client: MagicMock,
        local_store: LocalStore,
        threat_store: ThreatStore,
    ) -> None:
        """Test that ingestion pipeline saves ThreatRecords end-to-end."""
        start_date = datetime(2023, 6, 1, tzinfo=UTC)
        end_date = datetime(2023, 6, 30, tzinfo=UTC)

        pipeline = CVEPipeline(
            nvd_client=mock_nvd_client,
            store=local_store,
            start_date=start_date,
            end_date=end_date,
            threat_store=threat_store,
            mitre_techniques=[],
        )

        result = pipeline.run()

        assert len(result) == 3
        records = threat_store.get_all()
        assert len(records) == 3

        record_ids = {r.record_id for r in records}
        assert "CVE-2023-12345" in record_ids
        assert "CVE-2023-12346" in record_ids
        assert "CVE-2023-12347" in record_ids

    def test_threat_record_fields_saved_correctly(
        self,
        mock_nvd_client: MagicMock,
        local_store: LocalStore,
        threat_store: ThreatStore,
    ) -> None:
        """Test that ThreatRecord fields are preserved through the pipeline."""
        start_date = datetime(2023, 6, 1, tzinfo=UTC)
        end_date = datetime(2023, 6, 30, tzinfo=UTC)

        pipeline = CVEPipeline(
            nvd_client=mock_nvd_client,
            store=local_store,
            start_date=start_date,
            end_date=end_date,
            threat_store=threat_store,
            mitre_techniques=[],
        )

        pipeline.run()

        record = threat_store.get_by_id("CVE-2023-12345")
        assert record is not None
        assert record.source == "NVD"
        assert record.severity_score == 9.8
        assert "CWE-79" in record.tags
        assert "Remote code execution" in record.description

    def test_duplicate_records_not_double_saved(
        self,
        mock_nvd_client: MagicMock,
        local_store: LocalStore,
        threat_store: ThreatStore,
    ) -> None:
        """Test that running pipeline twice doesn't create duplicate records."""
        start_date = datetime(2023, 6, 1, tzinfo=UTC)
        end_date = datetime(2023, 6, 30, tzinfo=UTC)

        pipeline = CVEPipeline(
            nvd_client=mock_nvd_client,
            store=local_store,
            start_date=start_date,
            end_date=end_date,
            threat_store=threat_store,
            mitre_techniques=[],
        )

        pipeline.run()
        first_count = len(threat_store.get_all())

        pipeline.run()
        second_count = len(threat_store.get_all())

        assert first_count == second_count == 3

    def test_normalizer_extracts_cwe_tags(self) -> None:
        """Test that normalizer correctly extracts CWE tags from description."""
        raw_cve = {
            "id": "CVE-2023-99999",
            "description": "Vulnerability due to CWE-89 SQL injection and CWE-79 XSS.",
            "cvss_score": 8.0,
            "published_date": "2023-07-01T00:00:00",
            "references": [],
        }

        record = cve_to_threat_record(raw_cve)

        assert "CWE-89" in record.tags
        assert "CWE-79" in record.tags
        assert record.source == "NVD"
        assert record.severity_score == 8.0

    def test_empty_fetch_handles_gracefully(
        self,
        local_store: LocalStore,
        threat_store: ThreatStore,
    ) -> None:
        """Test that empty API response is handled gracefully."""
        mock_client = MagicMock()
        mock_client.fetch_cves.return_value = []

        start_date = datetime(2023, 6, 1, tzinfo=UTC)
        end_date = datetime(2023, 6, 30, tzinfo=UTC)

        pipeline = CVEPipeline(
            nvd_client=mock_client,
            store=local_store,
            start_date=start_date,
            end_date=end_date,
            threat_store=threat_store,
            mitre_techniques=[],
        )

        result = pipeline.run()

        assert result == []
        assert len(threat_store.get_all()) == 0

    def test_invalid_records_filtered_during_transform(
        self,
        local_store: LocalStore,
        threat_store: ThreatStore,
    ) -> None:
        """Test that invalid records are filtered during transformation."""
        mock_client = MagicMock()
        mock_client.fetch_cves.return_value = [
            {"id": "", "description": "missing id"},
            {"description": "no id at all"},
            {"id": "CVE-2023-VALID", "description": "valid record", "cvss_score": 5.0},
            "not-a-dict",
            None,
        ]

        start_date = datetime(2023, 6, 1, tzinfo=UTC)
        end_date = datetime(2023, 6, 30, tzinfo=UTC)

        pipeline = CVEPipeline(
            nvd_client=mock_client,
            store=local_store,
            start_date=start_date,
            end_date=end_date,
            threat_store=threat_store,
            mitre_techniques=[],
        )

        result = pipeline.run()

        assert len(result) == 1
        assert result[0]["id"] == "CVE-2023-VALID"

    def test_tmp_directory_cleaned_up(self) -> None:
        """Verify that tmp directory cleanup works properly."""
        tmp_dir = Path(tempfile.mkdtemp(prefix="test_cleanup_"))
        test_file = tmp_dir / "test.txt"
        test_file.write_text("test content")

        assert tmp_dir.exists()
        shutil.rmtree(tmp_dir, ignore_errors=True)
        assert not tmp_dir.exists()
