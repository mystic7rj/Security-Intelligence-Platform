"""External-facing prediction API functions."""

from __future__ import annotations

from typing import Any

from mapping.normalizer import ThreatRecord
from ml.model_selector import ModelSelector
from ml.prediction_pipeline import PredictionPipeline, PredictionResult


def _safe_error_result(record_id: str, model_used: str) -> PredictionResult:
    return PredictionResult(
        record_id=record_id,
        predicted_label="low",
        confidence_score=0.0,
        model_used=model_used,
    )


def predict_threat(record: ThreatRecord) -> PredictionResult:
    """Predict one ThreatRecord without exposing internal exceptions."""
    try:
        pipeline = PredictionPipeline()
        return pipeline.predict(record)
    except Exception:
        record_id = str(getattr(record, "record_id", "") or "")
        return _safe_error_result(record_id=record_id, model_used="unavailable")


def predict_threats(records: list[ThreatRecord]) -> list[PredictionResult]:
    """Predict batch ThreatRecords without exposing internal exceptions."""
    try:
        pipeline = PredictionPipeline()
        return pipeline.predict_batch(records)
    except Exception:
        if not isinstance(records, list):
            return [_safe_error_result(record_id="", model_used="unavailable")]
        return [
            _safe_error_result(
                record_id=str(getattr(record, "record_id", "") or ""),
                model_used="unavailable",
            )
            for record in records
        ]


def get_model_info() -> dict[str, Any]:
    """Return currently selected model info and known metrics."""
    try:
        selector = ModelSelector()
        model_name = selector.get_best_model()
        report_entries = selector.list_available_models()
        metrics = {}
        for entry in report_entries:
            if str(entry.get("model_name", "")).lower() == model_name.lower():
                metrics = entry
                break
        return {"model_name": model_name, "metrics": metrics}
    except Exception:
        return {"model_name": "unavailable", "metrics": {}}

