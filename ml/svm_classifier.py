"""SVM model wrapper for severity classification."""

from __future__ import annotations

from sklearn.svm import SVC

from config.settings import get_settings


class SVMModel:
    """Config-driven Support Vector Machine classifier wrapper."""

    def __init__(self) -> None:
        settings = get_settings()
        self._model = SVC(
            kernel=settings.SVM_KERNEL,
            C=settings.SVM_C,
            random_state=settings.RANDOM_STATE,
            # Imbalanced severity classes -> reweight minority classes, and
            # enable probability estimates for calibrated confidence scores.
            class_weight="balanced",
            probability=True,
        )

    def train(self, X_train, y_train) -> None:
        """Fit SVM classifier."""
        self._model.fit(X_train, y_train)

    def predict(self, X):
        """Predict class labels for input features."""
        return self._model.predict(X)

    def get_support_vectors_count(self) -> int:
        """Return support vector count for fitted model."""
        if not hasattr(self._model, "support_"):
            return 0
        return int(len(self._model.support_))

    @property
    def model(self) -> SVC:
        """Expose underlying scikit-learn model."""
        return self._model

