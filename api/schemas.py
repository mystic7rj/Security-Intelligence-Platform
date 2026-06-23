"""Request/response models for the web API layer.

These are the API-facing shapes consumed by the React frontend. Internal
domain models (``ThreatRecord``, ``PredictionResult``, ``Alert``) are reused
directly where they already provide the right shape.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class HealthStatus(BaseModel):
    """Liveness/readiness payload for ``GET /api/health``."""

    status: str = "ok"
    app_name: str = ""
    version: str = ""


class ModelInfo(BaseModel):
    """Currently selected model and its known metrics."""

    model_name: str = "unavailable"
    metrics: dict = Field(default_factory=dict)


class MitreCount(BaseModel):
    """A MITRE technique id and how often it appears across records."""

    id: str
    count: int


class SourceCount(BaseModel):
    """A data source and how many records came from it."""

    source: str
    count: int


class DashboardSummary(BaseModel):
    """Aggregated dashboard view over stored threat records and alerts."""

    total_threats: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    active_alerts: int = 0
    top_mitre: list[MitreCount] = Field(default_factory=list)
    sources: list[SourceCount] = Field(default_factory=list)
    last_ingestion: str | None = None


class PredictRequest(BaseModel):
    """Input for ``POST /api/predict`` — free-text CVE description + metadata."""

    description: str = ""
    title: str = ""
    source: str = "NVD"


class SearchResult(BaseModel):
    """A single semantic-search hit (slimmed for transport)."""

    record_id: str = ""
    source: str = ""
    title: str = ""
    severity_score: float | None = None
    mitre_technique_ids: list[str] = Field(default_factory=list)
    snippet: str = ""


class CorrelationGroup(BaseModel):
    """A correlated group of threats with its impact assessment."""

    group_id: str
    size: int = 0
    correlation_score: float = 0.0
    primary_technique: str = "unknown"
    group_summary: str = ""
    impact_score: float = 0.0
    impact_level: str = "low"
    blast_radius: str = "isolated"
    recommended_priority: int = 5
    record_ids: list[str] = Field(default_factory=list)


class ReportSummary(BaseModel):
    """Metadata for a saved report (without the heavy translations list)."""

    filename: str
    title: str = ""
    generated_at: str = ""
    total_threats: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0


class ReportGenerateResponse(BaseModel):
    """Outcome of a report-generation request."""

    filename: str
    llm_used: bool = False
    summary: ReportSummary
