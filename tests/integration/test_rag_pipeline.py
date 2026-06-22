"""Integration tests for the RAG pipeline.

Tests the full flow: index records -> embed -> store in ChromaDB -> retrieve.
Uses temporary ChromaDB directory and cleans up after tests.
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from mapping.normalizer import ThreatRecord
from rag.pipeline import RAGPipeline, RAGResult
from retrieval.threat_retriever import ThreatRetriever
from vectorstore.chroma_store import ChromaStore
from vectorstore.embedder import ThreatEmbedder
from vectorstore.indexer import ThreatIndexer


class TestRAGPipelineIntegration:
    """Integration tests for the full RAG pipeline."""

    @pytest.fixture(autouse=True)
    def setup_tmp_dirs(self) -> None:
        """Create temporary directories and clean up after test."""
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="test_rag_"))
        self.chroma_dir = self.tmp_dir / "chroma"
        self.chroma_dir.mkdir(parents=True)
        yield
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    @pytest.fixture
    def mock_settings(self):
        """Create mock settings for ChromaDB."""
        settings = MagicMock()
        settings.CHROMA_PERSIST_DIR = str(self.chroma_dir)
        settings.CHROMA_COLLECTION_NAME = "test_threats"
        settings.EMBEDDING_MODEL = "all-MiniLM-L6-v2"
        settings.MAX_RETRIEVAL_RESULTS = 5
        settings.SIMILARITY_THRESHOLD = 0.3  # Lower for test
        settings.MAX_CONTEXT_RECORDS = 5
        return settings

    @pytest.fixture
    def sample_records(self) -> list[ThreatRecord]:
        """Create sample ThreatRecords for testing."""
        return [
            ThreatRecord(
                record_id="CVE-2023-RAG-001",
                source="NVD",
                title="SQL Injection Vulnerability",
                description="A critical SQL injection vulnerability allows remote attackers "
                "to execute arbitrary SQL commands via crafted input parameters.",
                severity_score=9.8,
                published_date="2023-06-01T00:00:00",
                tags=["sql-injection", "database", "CWE-89"],
                mitre_technique_ids=["T1190"],
            ),
            ThreatRecord(
                record_id="CVE-2023-RAG-002",
                source="NVD",
                title="Cross-Site Scripting XSS",
                description="A stored cross-site scripting vulnerability in the web "
                "application allows attackers to inject malicious JavaScript.",
                severity_score=7.5,
                published_date="2023-06-02T00:00:00",
                tags=["xss", "web", "CWE-79"],
                mitre_technique_ids=["T1189"],
            ),
            ThreatRecord(
                record_id="CVE-2023-RAG-003",
                source="NVD",
                title="Ransomware Campaign",
                description="A ransomware campaign targeting financial institutions "
                "encrypts files and demands cryptocurrency payment.",
                severity_score=9.0,
                published_date="2023-06-03T00:00:00",
                tags=["ransomware", "finance", "encryption"],
                mitre_technique_ids=["T1486"],
            ),
            ThreatRecord(
                record_id="CVE-2023-RAG-004",
                source="MITRE",
                title="Phishing Attack Technique",
                description="Spear phishing emails with malicious attachments targeting "
                "employees in the healthcare sector.",
                severity_score=6.5,
                published_date="2023-06-04T00:00:00",
                tags=["phishing", "healthcare", "email"],
                mitre_technique_ids=["T1566"],
            ),
            ThreatRecord(
                record_id="CVE-2023-RAG-005",
                source="NVD",
                title="Buffer Overflow Vulnerability",
                description="A buffer overflow in memory handling allows execution of "
                "arbitrary code with elevated privileges.",
                severity_score=8.5,
                published_date="2023-06-05T00:00:00",
                tags=["buffer-overflow", "memory", "CWE-120"],
                mitre_technique_ids=["T1203"],
            ),
        ]

    def test_full_index_embed_store_flow(
        self, mock_settings, sample_records: list[ThreatRecord]
    ) -> None:
        """Test that records can be indexed and stored in ChromaDB."""
        with patch("vectorstore.chroma_store.get_settings", return_value=mock_settings):
            with patch("vectorstore.embedder.get_settings", return_value=mock_settings):
                store = ChromaStore()
                embedder = ThreatEmbedder()
                indexer = ThreatIndexer()
                indexer._store = store
                indexer._embedder = embedder

                results = indexer.index_all(sample_records)

                assert results["success"] == 5
                assert results["failed"] == 0
                assert results["skipped"] == 0

                assert store.count() == 5

    def test_semantic_search_returns_relevant_records(
        self, mock_settings, sample_records: list[ThreatRecord]
    ) -> None:
        """Test that semantic search returns relevant records."""
        with patch("vectorstore.chroma_store.get_settings", return_value=mock_settings):
            with patch("vectorstore.embedder.get_settings", return_value=mock_settings):
                with patch("retrieval.threat_retriever.get_settings", return_value=mock_settings):
                    store = ChromaStore()
                    embedder = ThreatEmbedder()
                    indexer = ThreatIndexer()
                    indexer._store = store
                    indexer._embedder = embedder

                    indexer.index_all(sample_records)

                    retriever = ThreatRetriever()
                    retriever._store = store
                    retriever._embedder = embedder

                    results = retriever.search("SQL injection database attack")

                    assert len(results) >= 1
                    record_ids = [r.record_id for r in results]
                    assert any("RAG-001" in rid for rid in record_ids)

    def test_search_ransomware_returns_ransomware_record(
        self, mock_settings, sample_records: list[ThreatRecord]
    ) -> None:
        """Test that searching for ransomware returns the ransomware record."""
        with patch("vectorstore.chroma_store.get_settings", return_value=mock_settings):
            with patch("vectorstore.embedder.get_settings", return_value=mock_settings):
                with patch("retrieval.threat_retriever.get_settings", return_value=mock_settings):
                    store = ChromaStore()
                    embedder = ThreatEmbedder()
                    indexer = ThreatIndexer()
                    indexer._store = store
                    indexer._embedder = embedder
                    indexer.index_all(sample_records)

                    retriever = ThreatRetriever()
                    retriever._store = store
                    retriever._embedder = embedder

                    results = retriever.search("ransomware financial encryption")

                    assert len(results) >= 1
                    found_ransomware = any(
                        "ransomware" in r.title.lower() or "RAG-003" in r.record_id
                        for r in results
                    )
                    assert found_ransomware

    def test_get_context_for_llm_returns_non_empty_string(
        self, mock_settings, sample_records: list[ThreatRecord]
    ) -> None:
        """Test that get_context_for_llm returns non-empty context string."""
        with patch("vectorstore.chroma_store.get_settings", return_value=mock_settings):
            with patch("vectorstore.embedder.get_settings", return_value=mock_settings):
                with patch("retrieval.threat_retriever.get_settings", return_value=mock_settings):
                    store = ChromaStore()
                    embedder = ThreatEmbedder()
                    indexer = ThreatIndexer()
                    indexer._store = store
                    indexer._embedder = embedder
                    indexer.index_all(sample_records)

                    retriever = ThreatRetriever()
                    retriever._store = store
                    retriever._embedder = embedder

                    context = retriever.get_context_for_llm("phishing email attack")

                    assert context
                    assert len(context) > 0
                    assert "Threat" in context
                    assert "ID:" in context

    def test_duplicate_indexing_skipped(
        self, mock_settings, sample_records: list[ThreatRecord]
    ) -> None:
        """Test that duplicate records are skipped during indexing."""
        with patch("vectorstore.chroma_store.get_settings", return_value=mock_settings):
            with patch("vectorstore.embedder.get_settings", return_value=mock_settings):
                store = ChromaStore()
                embedder = ThreatEmbedder()
                indexer = ThreatIndexer()
                indexer._store = store
                indexer._embedder = embedder

                first_results = indexer.index_all(sample_records)
                assert first_results["success"] == 5

                second_results = indexer.index_all(sample_records)
                assert second_results["success"] == 0
                assert second_results["skipped"] == 5

                assert store.count() == 5

    def test_empty_query_returns_empty_results(
        self, mock_settings, sample_records: list[ThreatRecord]
    ) -> None:
        """Test that empty query returns empty results."""
        with patch("vectorstore.chroma_store.get_settings", return_value=mock_settings):
            with patch("vectorstore.embedder.get_settings", return_value=mock_settings):
                with patch("retrieval.threat_retriever.get_settings", return_value=mock_settings):
                    store = ChromaStore()
                    embedder = ThreatEmbedder()
                    indexer = ThreatIndexer()
                    indexer._store = store
                    indexer._embedder = embedder
                    indexer.index_all(sample_records)

                    retriever = ThreatRetriever()
                    retriever._store = store
                    retriever._embedder = embedder

                    results = retriever.search("")
                    assert results == []

                    results = retriever.search("   ")
                    assert results == []

    def test_indexer_handles_invalid_records(self, mock_settings) -> None:
        """Test that indexer handles invalid records gracefully."""
        with patch("vectorstore.chroma_store.get_settings", return_value=mock_settings):
            with patch("vectorstore.embedder.get_settings", return_value=mock_settings):
                store = ChromaStore()
                embedder = ThreatEmbedder()
                indexer = ThreatIndexer()
                indexer._store = store
                indexer._embedder = embedder

                records = [
                    ThreatRecord(record_id="", description="no id"),
                    ThreatRecord(record_id="valid-id", title="Valid", description="content"),
                ]

                results = indexer.index_all(records)

                assert results["success"] == 1
                assert results["failed"] == 1

    def test_get_by_id_retrieves_indexed_record(
        self, mock_settings, sample_records: list[ThreatRecord]
    ) -> None:
        """Test that indexed records can be retrieved by ID."""
        with patch("vectorstore.chroma_store.get_settings", return_value=mock_settings):
            with patch("vectorstore.embedder.get_settings", return_value=mock_settings):
                store = ChromaStore()
                embedder = ThreatEmbedder()
                indexer = ThreatIndexer()
                indexer._store = store
                indexer._embedder = embedder
                indexer.index_all(sample_records)

                result = store.get_by_id("CVE-2023-RAG-001")

                assert result is not None
                assert result["record_id"] == "CVE-2023-RAG-001"
                assert "SQL" in result["document"]

    def test_tmp_chroma_directory_cleaned_up(self) -> None:
        """Verify that tmp ChromaDB directory cleanup works properly."""
        tmp_dir = Path(tempfile.mkdtemp(prefix="test_chroma_cleanup_"))
        chroma_dir = tmp_dir / "chroma"
        chroma_dir.mkdir()
        (chroma_dir / "test.db").write_bytes(b"test")

        assert chroma_dir.exists()
        shutil.rmtree(tmp_dir, ignore_errors=True)
        assert not tmp_dir.exists()
