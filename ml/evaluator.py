"""Evaluation and model comparison helpers for multiclass classifiers."""

from __future__ import annotations

from typing import Any

from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score


def evaluate(y_true, y_pred, model_name: str) -> dict[str, Any]:
    """Evaluate predictions and return metrics dictionary."""
    accuracy = float(accuracy_score(y_true, y_pred))
    precision = float(precision_score(y_true, y_pred, average="weighted", zero_division=0))
    recall = float(recall_score(y_true, y_pred, average="weighted", zero_division=0))
    f1 = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))
    cm = confusion_matrix(y_true, y_pred)

    print(f"\n{model_name} Evaluation")
    print(f"Accuracy : {accuracy:.4f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall   : {recall:.4f}")
    print(f"F1 Score : {f1:.4f}")
    print("Confusion Matrix:")
    print(cm)

    return {
        "model_name": model_name,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "confusion_matrix": cm.tolist(),
    }


def compare_models(results: list[dict[str, Any]]) -> None:
    """Print a comparison table across model evaluation results."""
    if not isinstance(results, list) or not results:
        print("No model results to compare.")
        return

    print("\nModel Comparison")
    print("-" * 75)
    print(f"{'Model':<20} {'Accuracy':<12} {'Precision':<12} {'Recall':<12} {'F1':<12}")
    print("-" * 75)
    for result in results:
        model_name = str(result.get("model_name", "unknown"))
        accuracy = float(result.get("accuracy", 0.0))
        precision = float(result.get("precision", 0.0))
        recall = float(result.get("recall", 0.0))
        f1 = float(result.get("f1_score", 0.0))
        print(
            f"{model_name:<20} {accuracy:<12.4f} {precision:<12.4f} "
            f"{recall:<12.4f} {f1:<12.4f}"
        )
    print("-" * 75)

