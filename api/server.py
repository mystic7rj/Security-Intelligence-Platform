"""FastAPI service exposing the security platform over REST/JSON.

Wraps the existing Python modules (prediction pipeline, threat store, alerts)
so a browser frontend can consume them. Heavy artifacts (the ML model, scaler
and vectorizer) are loaded once via ``lru_cache`` and reused across requests.

Run with::

    uvicorn api.server:app --reload --port 8000
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from functools import lru_cache
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from api.predictor import get_model_info
from api.schemas import (
    CorrelationGroup,
    DashboardSummary,
    HealthStatus,
    MitreCount,
    ModelInfo,
    PredictRequest,
    ReportGenerateResponse,
    ReportSummary,
    SearchResult,
    SourceCount,
)
from config.settings import get_settings
from correlation.alert_manager import Alert
from llm.report_generator import ReportGenerator
from mapping.normalizer import ThreatRecord
from ml.prediction_pipeline import PredictionPipeline, PredictionResult
from retrieval.threat_retriever import ThreatRetriever
from scripts.generate_correlation import CORRELATION_GROUPS_FILENAME
from storage.threat_store import ThreatStore

logger = logging.getLogger(__name__)

app = FastAPI(
    title="Security Intelligence Platform API",
    version=get_settings().CLI_VERSION,
    description="REST interface to threat data, ML severity prediction and alerts.",
)

# The Vite dev server runs on :5173 and proxies /api in development, but CORS
# is the safety net for any direct cross-origin access (e.g. a built frontend
# served elsewhere).
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@lru_cache(maxsize=1)
def get_pipeline() -> PredictionPipeline:
    """Load and cache the prediction pipeline (model/scaler/vectorizer).

    Cached so the model is read from disk only once for the process lifetime.
    """
    return PredictionPipeline()


def _severity_level(score: float | None) -> str:
    """Bucket a CVSS-style score into low/medium/high/critical.

    Uses the same thresholds as the Rich CLI dashboard so both surfaces agree.
    """
    settings = get_settings()
    value = float(score or 0.0)
    if value >= settings.CLI_SEVERITY_CRITICAL_MIN:
        return "critical"
    if value >= settings.CLI_SEVERITY_HIGH_MIN:
        return "high"
    if value >= settings.CLI_SEVERITY_MEDIUM_MIN:
        return "medium"
    return "low"


def _load_latest_alerts() -> list[Alert]:
    """Load alerts from the most recent ``alerts_*.json`` file on disk.

    ``AlertManager`` keeps alerts only in memory per run, so the dashboard's
    active-alert count has to come from the persisted output directory.
    """
    settings = get_settings()
    alert_dir = Path(settings.ALERT_OUTPUT_DIR)
    if not alert_dir.is_absolute():
        alert_dir = Path(__file__).resolve().parent.parent / alert_dir
    if not alert_dir.exists():
        return []

    files = sorted(alert_dir.glob("alerts_*.json"))
    if not files:
        return []

    latest = files[-1]  # filenames are timestamped, so lexical sort == chronological
    try:
        raw = json.loads(latest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        logger.warning("Could not read alerts file: %s", latest)
        return []

    if not isinstance(raw, list):
        return []

    alerts: list[Alert] = []
    for item in raw:
        try:
            alerts.append(Alert(**item))
        except Exception:  # noqa: BLE001 - skip malformed entries, keep the rest
            continue
    return alerts


@app.get("/api/health", response_model=HealthStatus)
def health() -> HealthStatus:
    """Basic liveness probe with app identity."""
    settings = get_settings()
    return HealthStatus(
        status="ok",
        app_name=settings.CLI_APP_NAME,
        version=settings.CLI_VERSION,
    )


@app.get("/api/model", response_model=ModelInfo)
def model() -> ModelInfo:
    """Return the currently selected model and its evaluation metrics."""
    info = get_model_info()
    return ModelInfo(
        model_name=str(info.get("model_name", "unavailable")),
        metrics=info.get("metrics") or {},
    )


@app.get("/api/dashboard/summary", response_model=DashboardSummary)
def dashboard_summary() -> DashboardSummary:
    """Aggregate stored threat records and alerts into dashboard metrics."""
    try:
        records = ThreatStore().get_all()
    except Exception:  # noqa: BLE001 - empty/missing store should not 500
        logger.exception("Failed to load threat records")
        records = []

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    mitre_counter: Counter[str] = Counter()
    source_counter: Counter[str] = Counter()
    last_ingestion: str | None = None

    for rec in records:
        counts[_severity_level(rec.severity_score)] += 1
        source_counter[rec.source or "unknown"] += 1
        for tech_id in rec.mitre_technique_ids:
            if tech_id:
                mitre_counter[tech_id] += 1
        published = (rec.published_date or "").strip()
        if published and (last_ingestion is None or published > last_ingestion):
            last_ingestion = published

    active_alerts = sum(1 for a in _load_latest_alerts() if a.status == "open")

    top_mitre = [
        MitreCount(id=tech_id, count=count)
        for tech_id, count in mitre_counter.most_common(5)
    ]
    sources = [
        SourceCount(source=source, count=count)
        for source, count in source_counter.most_common()
    ]

    return DashboardSummary(
        total_threats=len(records),
        critical=counts["critical"],
        high=counts["high"],
        medium=counts["medium"],
        low=counts["low"],
        active_alerts=active_alerts,
        top_mitre=top_mitre,
        sources=sources,
        last_ingestion=last_ingestion,
    )


@app.post("/api/predict", response_model=PredictionResult)
def predict(request: PredictRequest) -> PredictionResult:
    """Predict a severity bucket for a free-text CVE description."""
    record = ThreatRecord(
        source=request.source or "NVD",
        record_id="(user-input)",
        title=request.title or "",
        description=request.description or "",
    )
    try:
        return get_pipeline().predict(record)
    except Exception:  # noqa: BLE001 - degrade gracefully if no model is available
        logger.exception("Prediction failed")
        return PredictionResult(
            record_id=record.record_id,
            predicted_label="low",
            confidence_score=0.0,
            model_used="unavailable",
        )


@lru_cache(maxsize=1)
def get_retriever() -> ThreatRetriever:
    """Load and cache the semantic retriever (embedder + vector store)."""
    return ThreatRetriever()


@app.get("/api/search", response_model=list[SearchResult])
def search(
    q: str = Query(..., min_length=1, description="Free-text semantic query"),
    k: int = Query(8, ge=1, le=50, description="Max results"),
) -> list[SearchResult]:
    """Semantic search over the threat vector store. No LLM key required."""
    try:
        records = get_retriever().search(q, n_results=k)
    except Exception:  # noqa: BLE001 - missing/empty index should not 500
        logger.exception("Semantic search failed")
        return []

    results: list[SearchResult] = []
    for rec in records:
        description = (rec.description or "").strip()
        snippet = description[:280] + ("…" if len(description) > 280 else "")
        results.append(
            SearchResult(
                record_id=rec.record_id,
                source=rec.source,
                title=rec.title,
                severity_score=rec.severity_score,
                mitre_technique_ids=rec.mitre_technique_ids,
                snippet=snippet,
            )
        )
    return results


@app.get("/api/threats/{record_id}", response_model=ThreatRecord)
def get_threat(record_id: str) -> ThreatRecord:
    """Fetch a single stored threat record by id."""
    record = ThreatStore().get_by_id(record_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"No record: {record_id}")
    return record


@app.get("/api/alerts", response_model=list[Alert])
def alerts() -> list[Alert]:
    """List operational alerts from the most recent persisted alerts file."""
    return _load_latest_alerts()


@app.get("/api/correlation/groups", response_model=list[CorrelationGroup])
def correlation_groups() -> list[CorrelationGroup]:
    """Return persisted correlation-group summaries.

    Correlation is an O(N^2) batch job (see scripts/generate_correlation.py),
    so groups are read from disk rather than computed per request. Returns an
    empty list if the batch job has not been run yet.
    """
    settings = get_settings()
    alert_dir = Path(settings.ALERT_OUTPUT_DIR)
    if not alert_dir.is_absolute():
        alert_dir = Path(__file__).resolve().parent.parent / alert_dir
    path = alert_dir / CORRELATION_GROUPS_FILENAME
    if not path.exists():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(raw, list):
        return []

    groups: list[CorrelationGroup] = []
    for item in raw:
        try:
            groups.append(CorrelationGroup(**item))
        except Exception:  # noqa: BLE001 - skip malformed, keep the rest
            continue
    # Highest impact first so the UI surfaces the worst groups.
    groups.sort(key=lambda g: g.impact_score, reverse=True)
    return groups


def _report_dir() -> Path:
    settings = get_settings()
    report_dir = Path(settings.REPORT_OUTPUT_DIR)
    if not report_dir.is_absolute():
        report_dir = Path(__file__).resolve().parent.parent / report_dir
    return report_dir


def _summarize_report(filename: str, data: dict) -> ReportSummary:
    return ReportSummary(
        filename=filename,
        title=str(data.get("title", "")),
        generated_at=str(data.get("generated_at", "")),
        total_threats=int(data.get("total_threats", 0) or 0),
        critical_count=int(data.get("critical_count", 0) or 0),
        high_count=int(data.get("high_count", 0) or 0),
        medium_count=int(data.get("medium_count", 0) or 0),
        low_count=int(data.get("low_count", 0) or 0),
    )


@app.get("/api/reports", response_model=list[ReportSummary])
def reports() -> list[ReportSummary]:
    """List saved executive reports (metadata only, no translations)."""
    report_dir = _report_dir()
    if not report_dir.exists():
        return []
    summaries: list[ReportSummary] = []
    for path in sorted(report_dir.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict):
            summaries.append(_summarize_report(path.name, data))
    summaries.sort(key=lambda s: s.generated_at, reverse=True)
    return summaries


@app.get("/api/reports/{filename}")
def get_report(filename: str) -> dict:
    """Return the full content of one saved report by filename."""
    # Reject path traversal: only a bare filename under the report dir.
    if "/" in filename or "\\" in filename or ".." in filename:
        raise HTTPException(status_code=400, detail="Invalid filename")
    if not filename.endswith(".json"):
        filename = f"{filename}.json"
    path = _report_dir() / filename
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"No report: {filename}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=500, detail="Unreadable report") from exc


@app.post("/api/reports/generate", response_model=ReportGenerateResponse)
def generate_report(
    limit: int = Query(150, ge=1, le=2000, description="Max records to include"),
) -> ReportGenerateResponse:
    """Generate and persist an executive report over the highest-severity records.

    Capped by ``limit`` to stay responsive. Works without an LLM key (the
    translator falls back to deterministic, CVSS-derived summaries).
    """
    settings = get_settings()
    records = ThreatStore().get_all()
    # Highest severity first so a capped report covers the most important threats.
    records.sort(key=lambda r: (r.severity_score or 0.0), reverse=True)
    records = records[:limit]

    generator = ReportGenerator()
    report = generator.generate_report(records)
    filename = "threat_report"
    generator.save_report(report, filename)

    return ReportGenerateResponse(
        filename=f"{filename}.json",
        llm_used=bool(settings.LLM_API_KEY),
        summary=_summarize_report(f"{filename}.json", report.model_dump()),
    )


@app.get("/", include_in_schema=False)
def index() -> RedirectResponse:
    """Send the bare host to the bundled no-build UI."""
    return RedirectResponse(url="/ui/")


# Serve the no-build static UI (api/static/) at /ui. This is mounted last so it
# never shadows the /api routes above. The canonical Vite/React app lives in
# ../frontend; this static copy runs without any Node toolchain.
_STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/ui", StaticFiles(directory=str(_STATIC_DIR), html=True), name="ui")
