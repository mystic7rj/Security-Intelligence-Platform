"""Build and persist a feature dataset from ThreatStore records."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pandas as pd

from config.settings import get_settings
from features.extractor import extract_features
from mapping.normalizer import ThreatRecord
from storage.threat_store import ThreatStore

logger = logging.getLogger(__name__)

_DATASET_CSV = "dataset.csv"
_DATASET_JSON = "dataset.json"


def load_all_records() -> list[ThreatRecord]:
    """Load all ThreatRecord entries from the ThreatStore."""
    store = ThreatStore()
    return store.get_all()


def _severity_label(raw_score: object) -> str:
    """Map raw severity score (0-10) to the configured label buckets."""
    try:
        score = float(raw_score)
    except (TypeError, ValueError):
        score = 0.0

    score = max(0.0, min(score, 10.0))

    if score < 2.5:
        return "low"
    if score < 5.0:
        return "medium"
    if score < 7.5:
        return "high"
    return "critical"


def build_dataset() -> pd.DataFrame:
    """Build a supervised feature DataFrame for severity classification.

    Only records that carry a *real* severity score (i.e. NVD CVEs with a
    CVSS base score) are included — score-less records such as MITRE
    techniques have no ground-truth severity label and would otherwise
    collapse the dataset into a single ``low`` class.

    The raw ``description`` text is preserved as a column so the ML
    preprocessor can derive TF-IDF text features at train time. The leaky
    ``severity_score``/``has_severity`` features are intentionally still
    emitted here for transparency but are dropped before model training.
    """
    settings = get_settings()
    records = load_all_records()
    rows: list[dict[str, object]] = []

    for record in records:
        raw_severity = getattr(record, "severity_score", None)
        if raw_severity is None:
            # No ground-truth severity -> not a labelled training example.
            continue

        features = extract_features(record)
        if not features:
            continue

        rows.append(
            {
                **features,
                "description": str(getattr(record, "description", "") or ""),
                "severity_label": _severity_label(raw_severity),
            }
        )

    df = pd.DataFrame(rows)
    if df.empty:
        return df

    # Preserve the text + target columns; cap only the numeric feature width.
    reserved = {"description", "severity_label"}
    if settings.MAX_FEATURES > 0:
        numeric_columns = [col for col in df.columns if col not in reserved]
        limited = numeric_columns[: settings.MAX_FEATURES]
        df = df[[*limited, "description", "severity_label"]]
    return df


def save_dataset(df: pd.DataFrame) -> tuple[Path, Path]:
    """Persist dataset to configured processed directory as CSV and JSON."""
    settings = get_settings()
    processed_dir = Path(settings.PROCESSED_DATA_DIR)
    if not processed_dir.is_absolute():
        processed_dir = Path(__file__).resolve().parent.parent / processed_dir
    processed_dir.mkdir(parents=True, exist_ok=True)

    csv_path = processed_dir / _DATASET_CSV
    json_path = processed_dir / _DATASET_JSON

    df.to_csv(csv_path, index=False)
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(df.to_dict(orient="records"), fh, indent=2, default=str)

    return csv_path, json_path


def main() -> None:
    """CLI entrypoint to build and save dataset files."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )
    dataset = build_dataset()
    csv_path, json_path = save_dataset(dataset)
    logger.info("Dataset saved: %s (%d rows)", csv_path, len(dataset))
    logger.info("Dataset saved: %s", json_path)


if __name__ == "__main__":
    main()

