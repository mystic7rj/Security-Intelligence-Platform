"""Versioned model registry for saving/loading ML artifacts."""

from __future__ import annotations

from datetime import UTC, datetime
import json
from pathlib import Path
from typing import Any

import joblib

from config.settings import get_settings

_MODEL_SUFFIX = ".pkl"
_META_SUFFIX = ".meta.json"
_TIMESTAMP_FORMAT = "%Y%m%d%H%M%S"


def _models_dir() -> Path:
    settings = get_settings()
    model_dir = Path(settings.MODELS_DIR)
    if not model_dir.is_absolute():
        model_dir = Path(__file__).resolve().parent.parent / model_dir
    model_dir.mkdir(parents=True, exist_ok=True)
    return model_dir


def _timestamp_now() -> str:
    return datetime.now(UTC).strftime(_TIMESTAMP_FORMAT)


def save_model(model, model_name: str, metadata: dict[str, Any]) -> Path:
    """Save model with timestamp versioning and separate metadata file."""
    if not isinstance(model_name, str) or not model_name.strip():
        raise ValueError("model_name must be a non-empty string.")
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be a dictionary.")

    model_dir = _models_dir()
    timestamp = _timestamp_now()
    safe_name = model_name.strip().lower().replace(" ", "_")

    model_path = model_dir / f"{safe_name}_{timestamp}{_MODEL_SUFFIX}"
    meta_path = model_dir / f"{safe_name}_{timestamp}{_META_SUFFIX}"

    payload = {
        "model_name": safe_name,
        "timestamp": timestamp,
        **metadata,
    }

    joblib.dump(model, model_path)
    with open(meta_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, default=str)

    return model_path


def load_latest_model(model_name: str):
    """Load latest version of model by timestamp suffix."""
    if not isinstance(model_name, str) or not model_name.strip():
        raise ValueError("model_name must be a non-empty string.")

    safe_name = model_name.strip().lower().replace(" ", "_")
    model_dir = _models_dir()
    candidates = sorted(model_dir.glob(f"{safe_name}_*{_MODEL_SUFFIX}"))
    if not candidates:
        raise FileNotFoundError(f"No saved models found for: {safe_name}")

    latest = candidates[-1]
    return joblib.load(latest)


def list_models() -> list[dict[str, Any]]:
    """List all saved models with parsed metadata when available."""
    model_dir = _models_dir()
    entries: list[dict[str, Any]] = []

    for model_path in sorted(model_dir.glob(f"*{_MODEL_SUFFIX}")):
        stem = model_path.stem
        meta_path = model_dir / f"{stem}{_META_SUFFIX}"
        metadata: dict[str, Any] = {}
        if meta_path.exists():
            with open(meta_path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
                if isinstance(loaded, dict):
                    metadata = loaded
        entries.append(
            {
                "model_file": str(model_path),
                "metadata_file": str(meta_path) if meta_path.exists() else None,
                "metadata": metadata,
            }
        )
    return entries


def save_scaler(scaler, name: str = "standard_scaler") -> Path:
    """Save scaler artifact with timestamp versioning."""
    return save_model(
        scaler,
        name,
        {
            "model_type": "StandardScaler",
        },
    )


def get_latest_scaler():
    """Load latest saved scaler if present; otherwise return None."""
    try:
        return load_latest_model("standard_scaler")
    except FileNotFoundError:
        return None


def save_vectorizer(vectorizer, name: str = "tfidf_vectorizer") -> Path:
    """Save a fitted text vectorizer artifact with timestamp versioning."""
    return save_model(
        vectorizer,
        name,
        {
            "model_type": "TfidfVectorizer",
        },
    )


def get_latest_vectorizer():
    """Load latest saved TF-IDF vectorizer if present; otherwise return None."""
    try:
        return load_latest_model("tfidf_vectorizer")
    except FileNotFoundError:
        return None

