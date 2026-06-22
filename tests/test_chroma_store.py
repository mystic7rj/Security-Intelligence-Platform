"""Tests for ChromaStore add/query/count behavior with mocked chromadb."""

from types import SimpleNamespace

from vectorstore.chroma_store import ChromaStore


class _MockCollection:
    def __init__(self) -> None:
        self._data: dict[str, dict] = {}

    def upsert(self, ids, embeddings, metadatas, documents):
        for rec_id, emb, meta, doc in zip(ids, embeddings, metadatas, documents, strict=False):
            self._data[rec_id] = {
                "embedding": emb,
                "metadata": meta,
                "document": doc,
            }

    def query(self, query_embeddings, n_results):
        ids = list(self._data.keys())[:n_results]
        documents = [self._data[i]["document"] for i in ids]
        metadatas = [self._data[i]["metadata"] for i in ids]
        distances = [0.1 for _ in ids]
        return {
            "ids": [ids],
            "documents": [documents],
            "metadatas": [metadatas],
            "distances": [distances],
        }

    def get(self, ids):
        existing = [i for i in ids if i in self._data]
        return {
            "ids": existing,
            "documents": [self._data[i]["document"] for i in existing],
            "metadatas": [self._data[i]["metadata"] for i in existing],
        }

    def delete(self, ids):
        for rec_id in ids:
            self._data.pop(rec_id, None)

    def count(self):
        return len(self._data)


class _MockClient:
    def __init__(self):
        self._collection = _MockCollection()

    def get_or_create_collection(self, name):
        return self._collection


def test_add_query_count_flow(monkeypatch):
    monkeypatch.setitem(
        __import__("sys").modules,
        "chromadb",
        SimpleNamespace(PersistentClient=lambda path: _MockClient()),
    )
    store = ChromaStore()
    store.add("r1", [0.1, 0.2], {"source": "NVD"}, "doc one")
    assert store.count() == 1
    results = store.query([0.1, 0.2], n_results=5)
    assert isinstance(results, list)
    assert len(results) == 1
    assert results[0]["record_id"] == "r1"


def test_empty_query_returns_list(monkeypatch):
    monkeypatch.setitem(
        __import__("sys").modules,
        "chromadb",
        SimpleNamespace(PersistentClient=lambda path: _MockClient()),
    )
    store = ChromaStore()
    result = store.query([], n_results=5)
    assert isinstance(result, list)
    assert result == []

