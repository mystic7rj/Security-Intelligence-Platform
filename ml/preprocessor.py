"""Dataset loading and preprocessing utilities for ML training.

The supervised task is: **predict a CVE's severity bucket from its
description text plus structural metadata**. To keep the task honest, the
raw ``severity_score`` (and its ``has_severity`` flag) are *never* fed to
the model — the label is derived from that score, so including it would be
target leakage and produce meaningless ~100% accuracy.
"""

from __future__ import annotations

import logging
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from config.settings import get_settings

logger = logging.getLogger(__name__)

LABEL_MAPPING: dict[str, int] = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}
REQUIRED_COLUMNS: tuple[str, ...] = ("severity_label",)

# Columns that must never reach the model.
TARGET_COLUMN = "severity_label"
TEXT_COLUMN = "description"
# ``severity_label`` is a deterministic bucketing of ``severity_score``;
# feeding the score (or its presence flag) back in is target leakage.
LEAKY_COLUMNS: tuple[str, ...] = ("severity_score", "has_severity")

# TF-IDF configuration for the description text features.
TFIDF_MAX_FEATURES = 300
TFIDF_NGRAM_RANGE = (1, 2)


def load_dataset() -> pd.DataFrame:
    """Load the processed training dataset from configured location."""
    settings = get_settings()
    processed_dir = Path(settings.PROCESSED_DATA_DIR)
    if not processed_dir.is_absolute():
        processed_dir = Path(__file__).resolve().parent.parent / processed_dir
    dataset_path = processed_dir / "dataset.csv"

    if not dataset_path.exists():
        raise FileNotFoundError(f"Dataset file not found: {dataset_path}")
    return pd.read_csv(dataset_path)


def validate_dataset(df: pd.DataFrame) -> None:
    """Validate that the dataset has required structure/columns."""
    if not isinstance(df, pd.DataFrame):
        raise ValueError("Input dataset must be a pandas DataFrame.")
    if df.empty:
        raise ValueError("Input dataset is empty.")

    missing = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing:
        raise ValueError(f"Dataset missing required columns: {missing}")


def prepare_features(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.Series]:
    """Prepare model features ``X`` and encoded labels ``y``.

    The returned ``X`` keeps the raw ``description`` text column (consumed
    later by :func:`vectorize_and_scale`) but has all leaky columns removed.
    Raises ``ValueError`` if fewer than two severity classes are present —
    we never fabricate labels to paper over a degenerate dataset.
    """
    validate_dataset(df)

    working_df = df.copy(deep=True)
    label_series = working_df[TARGET_COLUMN].astype(str).str.lower().str.strip()

    unknown_labels = sorted(set(label_series.unique()) - set(LABEL_MAPPING.keys()))
    if unknown_labels:
        raise ValueError(f"Dataset contains unknown severity labels: {unknown_labels}")

    y = label_series.map(LABEL_MAPPING).astype(int)

    drop_columns = [TARGET_COLUMN, *(c for c in LEAKY_COLUMNS if c in working_df.columns)]
    X = working_df.drop(columns=drop_columns)

    # Coerce every non-text column to numeric.
    for column in X.columns:
        if column == TEXT_COLUMN:
            continue
        X[column] = pd.to_numeric(X[column], errors="coerce").fillna(0.0)

    numeric_columns = [c for c in X.columns if c != TEXT_COLUMN]
    if not numeric_columns and TEXT_COLUMN not in X.columns:
        raise ValueError("No feature columns available after dropping target label.")

    if y.nunique() <= 1:
        raise ValueError(
            "Training requires at least two severity classes, but the dataset "
            f"contains only: {sorted(label_series.unique())}. Ingest more varied "
            "CVE data (see scripts/bulk_ingest.py) and rebuild the dataset."
        )

    return X, y


def split_data(
    X: pd.DataFrame, y: pd.Series
) -> tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series]:
    """Split features/labels into train and test partitions."""
    settings = get_settings()
    if not isinstance(X, pd.DataFrame) or not isinstance(y, pd.Series):
        raise ValueError("X must be DataFrame and y must be Series.")
    if len(X) != len(y):
        raise ValueError("X and y must have the same number of rows.")
    if len(X) < 2:
        raise ValueError("At least 2 rows are required to split dataset.")

    return train_test_split(
        X,
        y,
        test_size=settings.TEST_SIZE,
        random_state=settings.RANDOM_STATE,
        stratify=y if len(y.unique()) > 1 else None,
    )


def _split_text(frame: pd.DataFrame) -> tuple[pd.DataFrame, pd.Series | None]:
    """Separate the text column from the numeric feature frame."""
    if TEXT_COLUMN in frame.columns:
        text = frame[TEXT_COLUMN].fillna("").astype(str)
        numeric = frame.drop(columns=[TEXT_COLUMN])
        return numeric, text
    return frame, None


def vectorize_and_scale(
    X_train: pd.DataFrame, X_test: pd.DataFrame
) -> tuple[np.ndarray, np.ndarray, StandardScaler, TfidfVectorizer | None]:
    """Scale numeric features and append TF-IDF text features.

    The scaler and TF-IDF vectorizer are fit on the **train** partition
    only (no leakage from the test set), then both partitions are
    transformed and horizontally stacked. The fitted scaler and vectorizer
    are returned so the prediction pipeline can reproduce the exact feature
    space at inference time. ``vectorizer`` is ``None`` when no usable text
    column is present (e.g. purely-numeric synthetic test fixtures).
    """
    if not isinstance(X_train, pd.DataFrame) or not isinstance(X_test, pd.DataFrame):
        raise ValueError("X_train and X_test must be pandas DataFrames.")
    if X_train.empty:
        raise ValueError("X_train is empty.")

    numeric_train, text_train = _split_text(X_train)
    numeric_test, text_test = _split_text(X_test)

    if list(numeric_train.columns) != list(numeric_test.columns):
        raise ValueError("X_train and X_test must have identical numeric columns.")

    scaler = StandardScaler()
    train_scaled = scaler.fit_transform(numeric_train)
    test_scaled = scaler.transform(numeric_test)

    vectorizer: TfidfVectorizer | None = None
    if text_train is not None and text_train.str.len().sum() > 0:
        vectorizer = TfidfVectorizer(
            max_features=TFIDF_MAX_FEATURES,
            ngram_range=TFIDF_NGRAM_RANGE,
            stop_words="english",
        )
        try:
            tfidf_train = vectorizer.fit_transform(text_train).toarray()
            tfidf_test = vectorizer.transform(text_test).toarray()
            train_scaled = np.hstack([train_scaled, tfidf_train])
            test_scaled = np.hstack([test_scaled, tfidf_test])
        except ValueError:
            # Empty vocabulary (all stop-words / blank) -> numeric only.
            logger.warning("TF-IDF produced an empty vocabulary; using numeric features only.")
            vectorizer = None

    return train_scaled, test_scaled, scaler, vectorizer
