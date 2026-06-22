"""Tests for RAG pipeline query flow with mocked dependencies."""

from llm.translator import TranslationResult
from mapping.normalizer import ThreatRecord
from rag.pipeline import RAGPipeline


def test_full_pipeline_flow_with_mocked_llm(monkeypatch):
    class _MockRetriever:
        def search(self, query):
            return [ThreatRecord(record_id="r1", title="Threat", description="Desc")]

        def get_context_for_llm(self, query):
            return "Context from retriever"

    class _MockTranslator:
        def translate_batch(self, records):
            return [
                TranslationResult(
                    record_id="r1",
                    original_title="Threat",
                    business_summary="Business summary",
                    risk_level="high",
                    recommended_actions=["Patch"],
                    affected_systems=["Web"],
                )
            ]

    pipeline = RAGPipeline()
    monkeypatch.setattr(pipeline, "_retriever", _MockRetriever())
    monkeypatch.setattr(pipeline, "_translator", _MockTranslator())

    result = pipeline.query("test query")
    translations = pipeline.query_and_translate("test query")

    assert result.query == "test query"
    assert len(result.retrieved_records) == 1
    assert len(translations) == 1


def test_rag_result_contains_retrieved_records(monkeypatch):
    pipeline = RAGPipeline()
    monkeypatch.setattr(
        pipeline,
        "_retriever",
        type(
            "R",
            (),
            {
                "search": lambda self, query: [ThreatRecord(record_id="r2", title="A", description="B")],
                "get_context_for_llm": lambda self, query: "ctx",
            },
        )(),
    )
    result = pipeline.query("another query")
    assert len(result.retrieved_records) == 1
    assert result.context_used == "ctx"

