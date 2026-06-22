"""End-to-end prediction pipeline from ThreatRecord to label/confidence."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import numpy as np
import pandas as pd
from pydantic import BaseModel, Field

from config.settings import get_settings
from features.extractor import extract_features
from mapping.normalizer import ThreatRecord
from ml.model_registry import get_latest_scaler, get_latest_vectorizer
from ml.model_selector import ModelSelector

_LABEL_MAP = {
    0: "low",
    1: "medium",
    2: "high",
    3: "critical",
}

# Numeric feature order used when the scaler does not expose feature names.
# Must match the non-leaky columns produced by ml.preprocessor.prepare_features
# (i.e. all features except severity_score / has_severity / description).
_FALLBACK_FEATURE_ORDER = [
    "word_count",
    "unique_word_count",
    "avg_word_length",
    "has_cve_reference",
    "has_ip_address",
    "has_url",
    "description_length",
    "keyword_density",
    "mitre_technique_count",
    "has_mitre_mapping",
    "tag_count",
    "source_encoded",
    "is_recent",
]


class PredictionResult(BaseModel):
    """Standardized output object for single-record predictions."""

    record_id: str = ""
    predicted_label: str = "low"
    confidence_score: float = 0.0
    model_used: str = ""
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class PredictionPipeline:
    """Load selected model/scaler and generate safe threat predictions."""

    def __init__(self, model_name: str | None = None) -> None:
        self._settings = get_settings()
        self._selector = ModelSelector()
        self._model_name = model_name or self._selector.get_best_model(
            metric=self._settings.MODEL_SELECTION_METRIC
        )
        self._model = self._selector.load_model(self._model_name)
        self._scaler = get_latest_scaler()
        self._vectorizer = get_latest_vectorizer()

        # Prefer the exact numeric column order the scaler was fitted on so
        # inference reproduces the training feature space precisely.
        names = getattr(self._scaler, "feature_names_in_", None)
        if names is not None:
            self._feature_order = [str(n) for n in names]
        else:
            self._feature_order = list(_FALLBACK_FEATURE_ORDER)

    def _validate_record(self, record: ThreatRecord) -> None:
        if not isinstance(record, ThreatRecord):
            raise ValueError("Input must be a ThreatRecord instance.")
        if not isinstance(record.record_id, str):
            raise ValueError("ThreatRecord.record_id must be a string.")

    def _vectorize_record(self, record: ThreatRecord) -> np.ndarray:
        features = extract_features(record)
        # Build numeric features as a single-row DataFrame in the trained
        # column order (a DataFrame avoids the sklearn "missing feature names"
        # warning and guarantees ordering).
        numeric = pd.DataFrame(
            [[float(features.get(name, 0.0)) for name in self._feature_order]],
            columns=self._feature_order,
        )
        if self._scaler is not None:
            matrix = self._scaler.transform(numeric)
        else:
            matrix = numeric.to_numpy(dtype=np.float64)

        if self._vectorizer is not None:
            description = str(getattr(record, "description", "") or "")
            tfidf = self._vectorizer.transform([description]).toarray()
            matrix = np.hstack([matrix, tfidf])

        return np.asarray(matrix, dtype=np.float64)

    def _predict_proba_or_score(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        if hasattr(self._model, "predict_proba"):
            probs = self._model.predict_proba(X)
            pred = np.argmax(probs, axis=1)
            conf = np.max(probs, axis=1)
            return pred, conf

        if hasattr(self._model, "decision_function"):
            scores = self._model.decision_function(X)
            if np.asarray(scores).ndim == 1:
                probs = 1.0 / (1.0 + np.exp(-scores))
                pred = (probs >= self._settings.PREDICTION_CONFIDENCE_THRESHOLD).astype(int)
                conf = np.clip(probs, 0.0, 1.0)
            else:
                stabilized = scores - np.max(scores, axis=1, keepdims=True)
                exp_scores = np.exp(stabilized)
                probs = exp_scores / np.sum(exp_scores, axis=1, keepdims=True)
                pred = np.argmax(probs, axis=1)
                conf = np.max(probs, axis=1)
            return np.asarray(pred), np.asarray(conf)

        pred = np.asarray(self._model.predict(X))
        conf = np.full(shape=pred.shape, fill_value=1.0, dtype=np.float64)
        return pred, conf

    def predict(self, record: ThreatRecord) -> PredictionResult:
        """Predict severity class for one ThreatRecord."""
        self._validate_record(record)
        vector = self._vectorize_record(record)
        pred_idx, conf = self._predict_proba_or_score(vector)
        class_idx = int(pred_idx[0]) if len(pred_idx) > 0 else 0
        label = _LABEL_MAP.get(class_idx, "low")
        confidence = float(conf[0]) if len(conf) > 0 else 0.0
        return PredictionResult(
            record_id=str(record.record_id or ""),
            predicted_label=label,
            confidence_score=confidence,
            model_used=str(self._model_name),
        )

    def predict_batch(self, records: list[ThreatRecord]) -> list[PredictionResult]:
        """Predict severity class for a list of ThreatRecords."""
        if not isinstance(records, list):
            raise ValueError("records must be a list of ThreatRecord objects.")
        results: list[PredictionResult] = []
        for record in records:
            results.append(self.predict(record))
        return results

