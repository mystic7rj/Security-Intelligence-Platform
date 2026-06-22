"""Tests for RandomForestModel wrapper."""

import numpy as np
from sklearn.datasets import make_classification

from ml.random_forest import RandomForestModel


def test_train_predict_on_synthetic_data():
    X, y = make_classification(
        n_samples=60,
        n_features=6,
        n_informative=4,
        n_redundant=0,
        n_classes=3,
        random_state=42,
    )
    model = RandomForestModel()
    model.train(X, y)
    preds = model.predict(X)
    assert len(preds) == len(y)
    assert np.issubdtype(np.asarray(preds).dtype, np.integer)


def test_feature_importances_returned():
    X, y = make_classification(
        n_samples=50,
        n_features=5,
        n_informative=3,
        n_redundant=0,
        n_classes=2,
        random_state=42,
    )
    model = RandomForestModel()
    model.train(X, y)
    importances = model.get_feature_importances()
    assert isinstance(importances, dict)
    assert len(importances) == 5

