"""Random Forest model wrapper for severity classification."""

from __future__ import annotations

from sklearn.ensemble import RandomForestClassifier

from config.settings import get_settings


class RandomForestModel:
    """Config-driven Random Forest classifier wrapper."""

    def __init__(self) -> None:
        settings = get_settings()
        self._model = RandomForestClassifier(
            n_estimators=settings.RF_N_ESTIMATORS,
            max_depth=settings.RF_MAX_DEPTH,
            random_state=settings.RANDOM_STATE,
            # CVE severity classes are imbalanced (few "low"); reweight so the
            # minority classes are not ignored.
            class_weight="balanced",
        )
        self._feature_names: list[str] = []
        self._feature_importances: dict[str, float] = {}

    def train(self, X_train, y_train) -> None:
        """Fit the classifier and cache sorted feature importances."""
        self._model.fit(X_train, y_train)

        if hasattr(X_train, "columns"):
            self._feature_names = [str(col) for col in X_train.columns]
        else:
            self._feature_names = [
                f"feature_{idx}" for idx in range(len(self._model.feature_importances_))
            ]

        importance_map = {
            name: float(importance)
            for name, importance in zip(self._feature_names, self._model.feature_importances_, strict=False)
        }
        self._feature_importances = dict(
            sorted(importance_map.items(), key=lambda item: item[1], reverse=True)
        )

    def predict(self, X):
        """Predict class labels for input features."""
        return self._model.predict(X)

    def get_feature_importances(self) -> dict[str, float]:
        """Return cached feature importances sorted descending."""
        return dict(self._feature_importances)

    @property
    def model(self) -> RandomForestClassifier:
        """Expose underlying scikit-learn model."""
        return self._model

