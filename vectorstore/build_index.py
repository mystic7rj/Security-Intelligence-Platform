"""Standalone command to index ThreatStore records into vector database."""

from __future__ import annotations

import logging

from storage.threat_store import ThreatStore
from vectorstore.indexer import ThreatIndexer


def main() -> None:
    """Load all ThreatRecords and index into Chroma vector store."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )
    store = ThreatStore()
    records = store.get_all()
    indexer = ThreatIndexer()
    summary = indexer.index_all(records)
    print(
        f"Index summary: total={len(records)} indexed={summary['success']} "
        f"skipped={summary['skipped']} failed={summary['failed']}"
    )


if __name__ == "__main__":
    main()

