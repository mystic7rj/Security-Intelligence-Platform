"""Tests for prediction pipeline single and batch outputs."""

import numpy as np

from mapping.normalizer import ThreatRecord
from ml.prediction_pipeline import PredictionPipeline, PredictionResult


class _MockModel:
    def predict_proba(self, X):
        rows = len(X)
        return np.tile(np.array([[0.1, 0.2, 0.6, 0.1]]), (rows, 1))


def test_prediction_result_shape(monkeypatch):
    monkeypatch.setattr("ml.prediction_pipeline.get_latest_scaler", lambda: None)
    monkeypatch.setattr(
        "ml.prediction_pipeline.ModelSelector",
        lambda: type(
            "Selector",
            (),
            {
                "get_best_model": lambda self, metric="f1": "svm",
                "load_model": lambda self, model_name: _MockModel(),
            },
        )(),
    )

    pipeline = PredictionPipeline()
    result = pipeline.predict(ThreatRecord(record_id="rec-1", description="sample"))
    assert isinstance(result, PredictionResult)
    assert result.record_id == "rec-1"
    assert result.predicted_label in {"low", "medium", "high", "critical"}
    assert 0.0 <= result.confidence_score <= 1.0


def test_batch_prediction_count(monkeypatch):
    monkeypatch.setattr("ml.prediction_pipeline.get_latest_scaler", lambda: None)
    monkeypatch.setattr(
        "ml.prediction_pipeline.ModelSelector",
        lambda: type(
            "Selector",
            (),
            {
                "get_best_model": lambda self, metric="f1": "svm",
                "load_model": lambda self, model_name: _MockModel(),
            },
        )(),
    )

    pipeline = PredictionPipeline()
    records = [
        ThreatRecord(record_id="r1", description="a"),
        ThreatRecord(record_id="r2", description="b"),
    ]
    results = pipeline.predict_batch(records)
    assert len(results) == 2

