"""Tests for ThreatIndexer skip behavior and summary counters."""

from mapping.normalizer import ThreatRecord
from vectorstore.indexer import ThreatIndexer


class _MockStore:
    def __init__(self) -> None:
        self._seen: set[str] = set()

    def add(self, record_id, embedding, metadata, document):
        self._seen.add(record_id)

    def get_by_id(self, record_id):
        if record_id in self._seen:
            return {"record_id": record_id}
        return None


class _MockEmbedder:
    def embed_text(self, text: str):
        return [0.1, 0.2, 0.3]


def test_skip_already_indexed(monkeypatch):
    mock_store = _MockStore()
    mock_store._seen.add("r1")

    indexer = ThreatIndexer()
    monkeypatch.setattr(indexer, "_store", mock_store)
    monkeypatch.setattr(indexer, "_embedder", _MockEmbedder())

    rec = ThreatRecord(record_id="r1", title="t", description="d")
    assert indexer.index_record(rec) is False


def test_success_failed_counts_returned(monkeypatch):
    indexer = ThreatIndexer()
    monkeypatch.setattr(indexer, "_store", _MockStore())
    monkeypatch.setattr(indexer, "_embedder", _MockEmbedder())

    records = [
        ThreatRecord(record_id="ok-1", title="a", description="b"),
        ThreatRecord(record_id="", title="bad", description="bad"),
        ThreatRecord(record_id="ok-2", title="c", description="d"),
    ]
    summary = indexer.index_all(records)
    assert "success" in summary and "failed" in summary and "skipped" in summary
    assert summary["success"] == 2
    assert summary["failed"] == 1

