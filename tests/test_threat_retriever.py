"""Tests for semantic retriever context formatting and empty behavior."""

from mapping.normalizer import ThreatRecord
from retrieval.threat_retriever import ThreatRetriever


class _MockStore:
    def query(self, embedding, n_results=5):
        return [
            {
                "record_id": "r1",
                "document": "sample threat description",
                "metadata": {"source": "NVD", "title": "Test Threat", "severity_score": 8.0},
                "similarity": 0.95,
            }
        ]


class _MockEmbedder:
    def embed_text(self, text: str):
        return [0.1, 0.2]


def test_get_context_for_llm_non_empty(monkeypatch):
    retriever = ThreatRetriever()
    monkeypatch.setattr(retriever, "_store", _MockStore())
    monkeypatch.setattr(retriever, "_embedder", _MockEmbedder())

    context = retriever.get_context_for_llm("find ransomware")
    assert isinstance(context, str)
    assert context.strip() != ""
    assert "Test Threat" in context


def test_empty_results_handled_gracefully(monkeypatch):
    retriever = ThreatRetriever()
    monkeypatch.setattr(retriever, "_store", type("S", (), {"query": lambda self, embedding, n_results=5: []})())
    monkeypatch.setattr(retriever, "_embedder", _MockEmbedder())

    results = retriever.search("anything", n_results=5)
    assert results == []

