"""Tests for ThreatEmbedder behavior with mocked embedding model."""

from types import SimpleNamespace

import numpy as np

from vectorstore import embedder as embedder_module


class _MockSentenceTransformer:
    def __init__(self, _name: str) -> None:
        self._dim = 8

    def encode(self, inputs, convert_to_numpy=True):
        if isinstance(inputs, str):
            return np.ones(self._dim, dtype=np.float32)
        return np.ones((len(inputs), self._dim), dtype=np.float32)


def test_embedding_dimension(monkeypatch):
    monkeypatch.setitem(
        __import__("sys").modules,
        "sentence_transformers",
        SimpleNamespace(SentenceTransformer=_MockSentenceTransformer),
    )
    embedder = embedder_module.ThreatEmbedder()
    assert embedder.get_embedding_dimension() == 8


def test_empty_text_returns_zero_vector(monkeypatch):
    monkeypatch.setitem(
        __import__("sys").modules,
        "sentence_transformers",
        SimpleNamespace(SentenceTransformer=_MockSentenceTransformer),
    )
    embedder = embedder_module.ThreatEmbedder()
    vector = embedder.embed_text("   ")
    assert len(vector) == 8
    assert all(v == 0.0 for v in vector)

