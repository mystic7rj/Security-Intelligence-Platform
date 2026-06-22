"""Tests for SVMModel wrapper."""

from sklearn.datasets import make_classification

from ml.svm_classifier import SVMModel


def test_train_predict_on_synthetic_data():
    X, y = make_classification(
        n_samples=50,
        n_features=4,
        n_informative=3,
        n_redundant=0,
        n_classes=2,
        random_state=42,
    )
    model = SVMModel()
    model.train(X, y)
    preds = model.predict(X)
    assert len(preds) == len(y)


def test_support_vector_count():
    X, y = make_classification(
        n_samples=40,
        n_features=4,
        n_informative=3,
        n_redundant=0,
        n_classes=2,
        random_state=42,
    )
    model = SVMModel()
    model.train(X, y)
    assert model.get_support_vectors_count() > 0

