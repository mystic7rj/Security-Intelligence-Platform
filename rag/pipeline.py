"""Full RAG pipeline: query -> retrieve -> build context -> translate."""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel, Field

from llm.translator import ThreatTranslator, TranslationResult
from mapping.normalizer import ThreatRecord
from retrieval.threat_retriever import ThreatRetriever


class RAGResult(BaseModel):
    """Structured retrieval output for an LLM query."""

    query: str
    retrieved_records: list[ThreatRecord] = Field(default_factory=list)
    context_used: str = ""
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class RAGPipeline:
    """High-level RAG workflow wrapper for query-time reasoning."""

    def __init__(self) -> None:
        self._retriever = ThreatRetriever()
        self._translator = ThreatTranslator()

    def query(self, user_query: str) -> RAGResult:
        """Retrieve relevant threats and context for a user query."""
        if not isinstance(user_query, str) or not user_query.strip():
            return RAGResult(query="", retrieved_records=[], context_used="")
        records = self._retriever.search(user_query)
        context = self._retriever.get_context_for_llm(user_query)
        return RAGResult(
            query=user_query.strip(),
            retrieved_records=records,
            context_used=context,
        )

    def query_and_translate(self, user_query: str) -> list[TranslationResult]:
        """Retrieve threat records and return translated business summaries."""
        result = self.query(user_query)
        if not result.retrieved_records:
            return []
        return self._translator.translate_batch(result.retrieved_records)


def main() -> None:
    """Standalone RAG pipeline demo entrypoint."""
    pipeline = RAGPipeline()
    result = pipeline.query("ransomware campaign against finance systems")
    print(f"Retrieved records: {len(result.retrieved_records)}")
    translations = pipeline.query_and_translate("ransomware campaign against finance systems")
    print(f"Translated records: {len(translations)}")


if __name__ == "__main__":
    main()

