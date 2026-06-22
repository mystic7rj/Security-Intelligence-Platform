"""Tests for prompt builder section requirements and context inclusion."""

from llm.prompt_builder import PromptBuilder
from mapping.normalizer import ThreatRecord


def test_prompts_contain_required_sections():
    builder = PromptBuilder()
    record = ThreatRecord(record_id="r1", title="Title", description="Desc", tags=["tag1"])
    context = "Context block"

    p1 = builder.build_translation_prompt(record, context)
    p2 = builder.build_report_prompt([record], context)
    p3 = builder.build_impact_prompt(record, context)

    for prompt in [p1, p2, p3]:
        assert "system" in prompt and "user" in prompt
        assert "senior security analyst" in prompt["system"].lower()
        assert "RAG CONTEXT:" in prompt["user"]


def test_rag_context_appears_in_output():
    builder = PromptBuilder()
    record = ThreatRecord(record_id="r2", title="Another", description="Threat desc")
    context = "Retrieved threat context for prompt"
    prompt = builder.build_translation_prompt(record, context)
    assert context in prompt["user"]

