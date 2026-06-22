"""Tests for model selector fallback and missing-model behavior."""

import pytest

from ml.model_selector import ModelNotFoundError, ModelSelector


def test_fallback_to_default_model(monkeypatch):
    monkeypatch.setattr(
        "ml.model_selector.get_settings",
        lambda: type(
            "S",
            (),
            {
                "MODELS_DIR": "data/models",
                "DEFAULT_MODEL": "svm",
                "MODEL_SELECTION_METRIC": "f1",
            },
        )(),
    )
    selector = ModelSelector()
    monkeypatch.setattr(selector, "_load_report", lambda: [])
    assert selector.get_best_model() == "svm"


def test_model_not_found_error(monkeypatch):
    selector = ModelSelector()

    def _missing(_name: str):
        raise FileNotFoundError("missing")

    monkeypatch.setattr("ml.model_selector.load_latest_model", _missing)
    with pytest.raises(ModelNotFoundError):
        selector.load_model("svm")

