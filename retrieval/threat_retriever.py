"""Semantic retrieval utilities over indexed threat intelligence records."""

from __future__ import annotations

from config.settings import get_settings
from mapping.normalizer import ThreatRecord
from vectorstore.chroma_store import ChromaStore
from vectorstore.embedder import ThreatEmbedder


class ThreatRetriever:
    """Retrieve semantically similar threat records and LLM context blocks."""

    def __init__(self) -> None:
        self._settings = get_settings()
        self._store = ChromaStore()
        self._embedder = ThreatEmbedder()

    def _result_to_record(self, result: dict) -> ThreatRecord:
        metadata = result.get("metadata", {}) if isinstance(result, dict) else {}
        return ThreatRecord(
            record_id=str(result.get("record_id", "") or ""),
            source=str(metadata.get("source", "") or ""),
            title=str(metadata.get("title", "") or ""),
            description=str(result.get("document", "") or ""),
            severity_score=float(metadata.get("severity_score", 0.0))
            if metadata.get("severity_score") is not None
            else None,
            published_date=str(metadata.get("published_date", "") or "") or None,
        )

    def search(self, query: str, n_results: int = 5) -> list[ThreatRecord]:
        """Run semantic text query and return filtered ThreatRecords."""
        if not isinstance(query, str) or not query.strip():
            return []
        top_k = min(int(n_results), int(self._settings.MAX_RETRIEVAL_RESULTS))
        embedding = self._embedder.embed_text(query)
        raw_results = self._store.query(embedding, n_results=top_k)
        filtered = [
            result
            for result in raw_results
            if float(result.get("similarity", 0.0)) >= float(self._settings.SIMILARITY_THRESHOLD)
        ]
        return [self._result_to_record(item) for item in filtered]

    def search_similar(self, record: ThreatRecord, n_results: int = 5) -> list[ThreatRecord]:
        """Find records semantically similar to a given ThreatRecord."""
        if not isinstance(record, ThreatRecord):
            return []
        tags = record.tags if isinstance(record.tags, list) else []
        query = f"{record.title} {record.description} {' '.join(str(tag) for tag in tags)}".strip()
        return self.search(query=query, n_results=n_results)

    def get_context_for_llm(self, query: str) -> str:
        """Build clean retrieval context block ready for LLM prompt injection."""
        matches = self.search(query, n_results=int(self._settings.MAX_RETRIEVAL_RESULTS))
        if not matches:
            return ""

        chunks: list[str] = []
        for idx, record in enumerate(matches, start=1):
            chunks.append(
                "\n".join(
                    [
                        f"[Threat {idx}]",
                        f"ID: {record.record_id}",
                        f"Source: {record.source}",
                        f"Title: {record.title}",
                        f"Description: {record.description}",
                        f"Severity: {record.severity_score if record.severity_score is not None else 'unknown'}",
                    ]
                )
            )
        return "\n\n".join(chunks)

