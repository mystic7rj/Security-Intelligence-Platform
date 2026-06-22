"""Indexer for writing ThreatRecord entries into semantic vector storage."""

from __future__ import annotations

import logging

from mapping.normalizer import ThreatRecord
from vectorstore.chroma_store import ChromaStore
from vectorstore.embedder import ThreatEmbedder

logger = logging.getLogger(__name__)


class ThreatIndexer:
    """Index ThreatRecords into ChromaDB-backed vector store."""

    def __init__(self) -> None:
        self._store = ChromaStore()
        self._embedder = ThreatEmbedder()

    def _build_document(self, record: ThreatRecord) -> str:
        tags = record.tags if isinstance(record.tags, list) else []
        tags_str = " ".join(str(tag) for tag in tags if tag)
        return f"{record.title} {record.description} {tags_str}".strip()

    def is_indexed(self, record_id: str) -> bool:
        """Return True if record already exists in vector store."""
        return self._store.get_by_id(record_id) is not None

    def index_record(self, record: ThreatRecord) -> bool:
        """Index one valid ThreatRecord, returning success status."""
        if not isinstance(record, ThreatRecord):
            logger.warning("Skipping malformed record object during indexing.")
            return False
        if not isinstance(record.record_id, str) or not record.record_id.strip():
            logger.warning("Skipping record with missing/invalid record_id.")
            return False
        if self.is_indexed(record.record_id):
            return False

        document = self._build_document(record)
        if not document.strip():
            logger.warning("Skipping record %s due to empty document text.", record.record_id)
            return False

        embedding = self._embedder.embed_text(document)
        metadata = {
            "source": str(record.source or ""),
            "title": str(record.title or ""),
            "severity_score": float(record.severity_score) if record.severity_score is not None else 0.0,
            "published_date": str(record.published_date or ""),
        }
        self._store.add(record.record_id, embedding, metadata, document)
        return True

    def index_all(self, records: list[ThreatRecord]) -> dict[str, int]:
        """Index all records and return success/failed/skipped counters."""
        if not isinstance(records, list):
            raise ValueError("records must be a list of ThreatRecord objects.")

        success = 0
        failed = 0
        skipped = 0

        for idx, record in enumerate(records, start=1):
            if idx % 50 == 0:
                logger.info(
                    "Index progress: processed=%d success=%d skipped=%d failed=%d",
                    idx,
                    success,
                    skipped,
                    failed,
                )

            if not isinstance(record, ThreatRecord):
                logger.warning("Skipping malformed record at index %d.", idx - 1)
                failed += 1
                continue

            if self.is_indexed(record.record_id):
                skipped += 1
                continue

            if self.index_record(record):
                success += 1
            else:
                failed += 1

        return {"success": success, "skipped": skipped, "failed": failed}

