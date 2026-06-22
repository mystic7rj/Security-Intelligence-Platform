"""Model selection utilities based on evaluation report and registry."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from config.settings import get_settings
from ml.model_registry import load_latest_model


class ModelNotFoundError(Exception):
    """Raised when a requested model cannot be loaded from registry."""


class ModelSelector:
    """Select and load best available model from persisted evaluation data."""

    def __init__(self) -> None:
        self._settings = get_settings()

    def _report_path(self) -> Path:
        models_dir = Path(self._settings.MODELS_DIR)
        if not models_dir.is_absolute():
            models_dir = Path(__file__).resolve().parent.parent / models_dir
        return models_dir / "evaluation_report.json"

    def _load_report(self) -> list[dict[str, Any]]:
        report_path = self._report_path()
        if not report_path.exists():
            return []
        with open(report_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, list):
            return []
        return [item for item in data if isinstance(item, dict)]

    def get_best_model(self, metric: str = "f1") -> str:
        """Return model with best metric score or configured fallback."""
        selected_metric = str(metric or self._settings.MODEL_SELECTION_METRIC)
        report = self._load_report()
        if not report:
            return str(self._settings.DEFAULT_MODEL)

        ranked = sorted(
            report,
            key=lambda item: float(item.get(selected_metric, 0.0)),
            reverse=True,
        )
        winner_name = str(ranked[0].get("model_name", "")).strip()
        return winner_name if winner_name else str(self._settings.DEFAULT_MODEL)

    def load_model(self, model_name: str):
        """Load latest model artifact by model name."""
        normalized_name = str(model_name or "").strip()
        if not normalized_name:
            raise ModelNotFoundError("Model name is required for loading.")

        alias_map = {
            "randomforest": "random_forest",
            "random_forest": "random_forest",
            "svm": "svm_classifier",
            "svm_classifier": "svm_classifier",
            "neuralnetwork": "neural_network",
            "neural_network": "neural_network",
        }
        target_name = alias_map.get(normalized_name.lower(), normalized_name.lower())

        try:
            return load_latest_model(target_name)
        except FileNotFoundError as exc:
            raise ModelNotFoundError(
                f"Model '{normalized_name}' not found in registry."
            ) from exc

    def list_available_models(self) -> list[dict[str, Any]]:
        """Return report-backed model metric entries."""
        return self._load_report()

