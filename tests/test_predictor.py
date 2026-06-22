"""Tests for public predictor API outputs and graceful exception handling."""

from collections.abc import Callable

from mapping.normalizer import ThreatRecord
from ml.prediction_pipeline import PredictionResult

from api import predictor


def test_get_model_info_keys(monkeypatch):
    monkeypatch.setattr(
        "api.predictor.ModelSelector",
        lambda: type(
            "Selector",
            (),
            {
                "get_best_model": lambda self: "svm",
                "list_available_models": lambda self: [{"model_name": "svm", "f1": 0.91}],
            },
        )(),
    )

    info = predictor.get_model_info()
    assert "model_name" in info
    assert "metrics" in info


def test_exception_handling_predict(monkeypatch):
    def _boom() -> Callable:
        raise RuntimeError("failure")

    monkeypatch.setattr("api.predictor.PredictionPipeline", _boom)
    result = predictor.predict_threat(ThreatRecord(record_id="r1"))
    assert isinstance(result, PredictionResult)
    assert result.model_used == "unavailable"

