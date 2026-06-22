"""ChromaDB wrapper that hides raw collection internals from callers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from config.settings import get_settings


class ChromaStore:
    """Safe wrapper around ChromaDB collection CRUD/query operations."""

    def __init__(self) -> None:
        settings = get_settings()
        persist_dir = Path(settings.CHROMA_PERSIST_DIR)
        if not persist_dir.is_absolute():
            persist_dir = Path(__file__).resolve().parent.parent / persist_dir
        persist_dir.mkdir(parents=True, exist_ok=True)

        import chromadb

        self._client = chromadb.PersistentClient(path=str(persist_dir))
        self._collection = self._client.get_or_create_collection(
            name=settings.CHROMA_COLLECTION_NAME
        )

    def add(self, record_id: str, embedding: list[float], metadata: dict, document: str) -> None:
        """Add or upsert one document embedding into vector collection."""
        if not isinstance(record_id, str) or not record_id.strip():
            raise ValueError("record_id must be a non-empty string.")
        if not isinstance(embedding, list) or not embedding:
            raise ValueError("embedding must be a non-empty list of floats.")
        if not isinstance(metadata, dict):
            raise ValueError("metadata must be a dict.")
        if not isinstance(document, str):
            raise ValueError("document must be a string.")

        self._collection.upsert(
            ids=[record_id],
            embeddings=[embedding],
            metadatas=[metadata],
            documents=[document],
        )

    def query(self, embedding: list[float], n_results: int = 5) -> list[dict[str, Any]]:
        """Query nearest neighbors and return normalized list of records."""
        if not isinstance(embedding, list) or not embedding:
            return []
        if self.count() == 0:
            return []

        response = self._collection.query(
            query_embeddings=[embedding],
            n_results=int(max(1, n_results)),
        )

        ids = (response.get("ids") or [[]])[0]
        docs = (response.get("documents") or [[]])[0]
        metas = (response.get("metadatas") or [[]])[0]
        distances = (response.get("distances") or [[]])[0]

        results: list[dict[str, Any]] = []
        for rec_id, doc, meta, dist in zip(ids, docs, metas, distances, strict=False):
            similarity = 1.0 / (1.0 + float(dist)) if dist is not None else 0.0
            results.append(
                {
                    "record_id": rec_id,
                    "document": doc or "",
                    "metadata": meta or {},
                    "distance": float(dist) if dist is not None else None,
                    "similarity": float(similarity),
                }
            )
        return results

    def get_by_id(self, record_id: str) -> dict[str, Any] | None:
        """Fetch one indexed record by ID, if present."""
        if not isinstance(record_id, str) or not record_id.strip():
            return None
        response = self._collection.get(ids=[record_id])
        ids = response.get("ids") or []
        if not ids:
            return None
        documents = response.get("documents") or []
        metadatas = response.get("metadatas") or []
        return {
            "record_id": ids[0],
            "document": documents[0] if documents else "",
            "metadata": metadatas[0] if metadatas else {},
        }

    def delete(self, record_id: str) -> None:
        """Delete one record by ID (no-op when missing)."""
        if not isinstance(record_id, str) or not record_id.strip():
            return
        self._collection.delete(ids=[record_id])

    def count(self) -> int:
        """Return indexed document count."""
        return int(self._collection.count())

