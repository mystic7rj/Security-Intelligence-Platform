"""Threat text embedder using sentence-transformers with lazy model caching."""

from __future__ import annotations

import logging

from config.settings import get_settings

logger = logging.getLogger(__name__)


class ThreatEmbedder:
    """Generate dense text embeddings for semantic retrieval."""

    def __init__(self) -> None:
        self._settings = get_settings()
        self._model = None
        self._embedding_dimension: int | None = None

    def _get_model(self):
        if self._model is None:
            from sentence_transformers import SentenceTransformer

            self._model = SentenceTransformer(self._settings.EMBEDDING_MODEL)
        return self._model

    def _zero_vector(self) -> list[float]:
        dim = self.get_embedding_dimension()
        return [0.0 for _ in range(dim)]

    def embed_text(self, text: str) -> list[float]:
        """Embed one text string; return zero vector for empty input."""
        if not isinstance(text, str) or not text.strip():
            logger.warning("Empty text encountered; returning zero embedding vector.")
            return self._zero_vector()
        model = self._get_model()
        vector = model.encode(text, convert_to_numpy=True)
        return [float(value) for value in vector.tolist()]

    def embed_batch(self, texts: list[str]) -> list[list[float]]:
        """Embed list of text strings with safe handling for malformed entries."""
        if not isinstance(texts, list):
            raise ValueError("texts must be a list of strings.")
        if not texts:
            return []

        valid_indices: list[int] = []
        valid_texts: list[str] = []
        results: list[list[float] | None] = [None] * len(texts)

        for idx, value in enumerate(texts):
            if not isinstance(value, str) or not value.strip():
                logger.warning("Empty text in batch index %d; using zero vector.", idx)
                results[idx] = self._zero_vector()
            else:
                valid_indices.append(idx)
                valid_texts.append(value)

        if valid_texts:
            model = self._get_model()
            embeddings = model.encode(valid_texts, convert_to_numpy=True)
            for idx, vector in zip(valid_indices, embeddings, strict=False):
                results[idx] = [float(value) for value in vector.tolist()]

        return [row if row is not None else self._zero_vector() for row in results]

    def get_embedding_dimension(self) -> int:
        """Return embedding vector dimension for configured model."""
        if self._embedding_dimension is None:
            model = self._get_model()
            probe = model.encode("dimension_probe", convert_to_numpy=True)
            self._embedding_dimension = int(len(probe))
        return int(self._embedding_dimension)

