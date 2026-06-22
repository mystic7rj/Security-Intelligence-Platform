"""Aggregate multi-model evaluation metrics and reporting utilities."""

from __future__ import annotations

import json
from pathlib import Path

from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

from config.settings import get_settings

CLASS_LABELS = [0, 1, 2, 3]


class EvaluationReport:
    """Collect, compare, and persist evaluation metrics for multiple models."""

    def __init__(self) -> None:
        self._results: list[dict] = []

    def add_model(self, model_name: str, y_true, y_pred) -> None:
        """Compute and store metrics for one model."""
        accuracy = float(accuracy_score(y_true, y_pred))
        precision = float(precision_score(y_true, y_pred, average="weighted", zero_division=0))
        recall = float(recall_score(y_true, y_pred, average="weighted", zero_division=0))
        f1 = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))

        per_class_scores = f1_score(
            y_true,
            y_pred,
            labels=CLASS_LABELS,
            average=None,
            zero_division=0,
        )
        per_class_f1 = {
            str(class_idx): float(score)
            for class_idx, score in zip(CLASS_LABELS, per_class_scores, strict=False)
        }

        self._results.append(
            {
                "model_name": str(model_name),
                "accuracy": accuracy,
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "per_class_f1": per_class_f1,
            }
        )

    def generate_report(self) -> list[dict]:
        """Print full comparison table and return collected metrics."""
        if not self._results:
            print("No model evaluations recorded.")
            return []

        print("\nComprehensive Evaluation Report")
        print("-" * 90)
        print(f"{'Model':<22} {'Accuracy':<12} {'Precision':<12} {'Recall':<12} {'F1':<12}")
        print("-" * 90)
        for row in self._results:
            print(
                f"{row['model_name']:<22} {row['accuracy']:<12.4f} {row['precision']:<12.4f} "
                f"{row['recall']:<12.4f} {row['f1']:<12.4f}"
            )
        print("-" * 90)
        return [dict(item) for item in self._results]

    def compare_all(self) -> dict | None:
        """Rank all models by weighted F1 and print winner."""
        if not self._results:
            print("No model evaluations recorded.")
            return None

        ranked = sorted(self._results, key=lambda item: float(item["f1"]), reverse=True)
        winner = ranked[0]
        print(f"Winner by F1: {winner['model_name']} ({winner['f1']:.4f})")
        return dict(winner)

    def save_report(self, path: str | None = None) -> Path:
        """Save report JSON to provided path or default models directory."""
        if path is None:
            settings = get_settings()
            models_dir = Path(settings.MODELS_DIR)
            if not models_dir.is_absolute():
                models_dir = Path(__file__).resolve().parent.parent / models_dir
            models_dir.mkdir(parents=True, exist_ok=True)
            report_path = models_dir / "evaluation_report.json"
        else:
            report_path = Path(path)
            if not report_path.is_absolute():
                report_path = Path(__file__).resolve().parent.parent / report_path
            report_path.parent.mkdir(parents=True, exist_ok=True)

        with open(report_path, "w", encoding="utf-8") as fh:
            json.dump(self._results, fh, indent=2, default=str)
        return report_path

