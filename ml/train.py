"""Train, evaluate, compare, and version-save RF/SVM/NN threat models."""

from __future__ import annotations

import logging
import numpy as np
from sklearn.model_selection import train_test_split

from config.settings import get_settings
from ml.evaluator import compare_models, evaluate
from ml.evaluation_report import EvaluationReport
from ml.model_registry import save_model, save_scaler, save_vectorizer
from ml.preprocessor import (
    load_dataset,
    prepare_features,
    split_data,
    vectorize_and_scale,
)
from ml.trainer import NeuralNetworkTrainer
from ml.random_forest import RandomForestModel
from ml.svm_classifier import SVMModel

logger = logging.getLogger(__name__)


def main() -> None:
    """Execute end-to-end training workflow."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )

    dataset = load_dataset()
    settings = get_settings()
    X, y = prepare_features(dataset)
    X_train, X_test, y_train, y_test = split_data(X, y)
    X_train_scaled, X_test_scaled, scaler, vectorizer = vectorize_and_scale(
        X_train, X_test
    )
    logger.info(
        "Feature matrix: %d numeric+text features over %d train / %d test rows.",
        int(X_train_scaled.shape[1]),
        int(X_train_scaled.shape[0]),
        int(X_test_scaled.shape[0]),
    )
    report = EvaluationReport()

    rf_model = RandomForestModel()
    rf_model.train(X_train_scaled, y_train)
    rf_pred = rf_model.predict(X_test_scaled)
    rf_results = evaluate(y_test, rf_pred, "RandomForest")
    report.add_model("RandomForest", y_test, rf_pred)

    results = [rf_results]
    svm_model = None

    svm_model = SVMModel()
    try:
        svm_model.train(X_train_scaled, y_train)
        svm_pred = svm_model.predict(X_test_scaled)
        svm_results = evaluate(y_test, svm_pred, "SVM")
        results.append(svm_results)
        report.add_model("SVM", y_test, svm_pred)
    except ValueError as exc:
        logger.error("SVM training failed; skipping SVM evaluation: %s", exc)

    X_nn_train, X_nn_val, y_nn_train, y_nn_val = train_test_split(
        X_train_scaled,
        np.asarray(y_train),
        test_size=settings.TEST_SIZE,
        random_state=settings.RANDOM_STATE,
        stratify=np.asarray(y_train) if len(set(np.asarray(y_train))) > 1 else None,
    )
    nn_trainer = NeuralNetworkTrainer(input_size=int(X_train_scaled.shape[1]))
    nn_trainer.train(X_nn_train, y_nn_train, X_nn_val, y_nn_val)
    nn_pred = nn_trainer.predict(X_test_scaled)
    nn_results = evaluate(y_test, nn_pred, "NeuralNetwork")
    results.append(nn_results)
    report.add_model("NeuralNetwork", y_test, nn_pred)

    compare_models(results)
    report.generate_report()
    winner = report.compare_all()
    report_path = report.save_report()

    rf_path = save_model(
        rf_model.model,
        "random_forest",
        {
            "model_type": "RandomForestClassifier",
            "feature_count": int(X_train.shape[1]),
            "train_rows": int(X_train.shape[0]),
        },
    )
    svm_path = None
    if svm_model is not None and hasattr(svm_model.model, "support_"):
        svm_path = save_model(
            svm_model.model,
            "svm_classifier",
            {
                "model_type": "SVC",
                "feature_count": int(X_train.shape[1]),
                "train_rows": int(X_train.shape[0]),
            },
        )
    scaler_path = save_scaler(scaler, "standard_scaler")
    vectorizer_path = None
    if vectorizer is not None:
        vectorizer_path = save_vectorizer(vectorizer, "tfidf_vectorizer")
    nn_path = save_model(
        nn_trainer.model,
        "neural_network",
        {
            "model_type": "ThreatClassifier",
            "feature_count": int(X_train.shape[1]),
            "train_rows": int(X_train.shape[0]),
        },
    )

    logger.info("Saved model artifact: %s", rf_path)
    if svm_path is not None:
        logger.info("Saved model artifact: %s", svm_path)
    logger.info("Saved model artifact: %s", scaler_path)
    if vectorizer_path is not None:
        logger.info("Saved model artifact: %s", vectorizer_path)
    logger.info("Saved model artifact: %s", nn_path)
    logger.info("Saved report artifact: %s", report_path)
    if isinstance(winner, dict):
        logger.info("Final winner model: %s", winner.get("model_name", "unknown"))


if __name__ == "__main__":
    main()

