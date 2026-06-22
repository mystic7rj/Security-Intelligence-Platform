"""Tests for ML dataset preprocessing helpers."""

import pandas as pd
import pytest

from ml.preprocessor import prepare_features, validate_dataset, vectorize_and_scale


def test_label_encoding():
    df = pd.DataFrame(
        {
            "f1": [1.0, 2.0, 3.0, 4.0],
            "f2": [0.1, 0.2, 0.3, 0.4],
            "severity_label": ["low", "medium", "high", "critical"],
        }
    )
    X, y = prepare_features(df)
    assert list(X.columns) == ["f1", "f2"]
    assert y.tolist() == [0, 1, 2, 3]


def test_missing_column_validation():
    df = pd.DataFrame({"f1": [1, 2, 3]})
    with pytest.raises(ValueError):
        validate_dataset(df)


def test_leaky_columns_are_dropped():
    """severity_score / has_severity must never reach the model (target leakage)."""
    df = pd.DataFrame(
        {
            "word_count": [10, 20, 30, 40],
            "severity_score": [1.0, 4.0, 6.0, 9.0],
            "has_severity": [1, 1, 1, 1],
            "description": ["a", "b", "c", "d"],
            "severity_label": ["low", "medium", "high", "critical"],
        }
    )
    X, y = prepare_features(df)
    assert "severity_score" not in X.columns
    assert "has_severity" not in X.columns
    assert "severity_label" not in X.columns
    # The raw text is retained for TF-IDF feature extraction downstream.
    assert "description" in X.columns


def test_single_class_dataset_raises():
    """A degenerate single-label dataset must fail loudly, not fabricate labels."""
    df = pd.DataFrame(
        {
            "word_count": [10, 20, 30],
            "description": ["x", "y", "z"],
            "severity_label": ["low", "low", "low"],
        }
    )
    with pytest.raises(ValueError):
        prepare_features(df)


def test_vectorize_and_scale_appends_tfidf_features():
    """When a description column is present, TF-IDF widens the feature matrix."""
    df = pd.DataFrame(
        {
            "word_count": [10, 20, 30, 40],
            "description": [
                "remote code execution buffer overflow",
                "denial of service crash",
                "information disclosure minor",
                "privilege escalation root access",
            ],
            "severity_label": ["critical", "high", "low", "critical"],
        }
    )
    X, y = prepare_features(df)
    X_train_scaled, X_test_scaled, scaler, vectorizer = vectorize_and_scale(
        X.iloc[:3], X.iloc[3:]
    )
    assert vectorizer is not None
    # One numeric column (word_count) + several TF-IDF columns.
    assert X_train_scaled.shape[1] > 1

