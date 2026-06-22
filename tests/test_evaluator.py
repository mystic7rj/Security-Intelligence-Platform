"""Tests for evaluator metrics and model comparison output."""

from ml.evaluator import compare_models, evaluate


def test_metrics_dict_contains_required_keys(capsys):
    y_true = [0, 1, 2, 3]
    y_pred = [0, 1, 1, 3]
    result = evaluate(y_true, y_pred, "UnitModel")

    required = {"accuracy", "precision", "recall", "f1_score", "confusion_matrix", "model_name"}
    assert required.issubset(result.keys())

    captured = capsys.readouterr()
    assert "UnitModel Evaluation" in captured.out


def test_compare_models_output(capsys):
    compare_models(
        [
            {
                "model_name": "RF",
                "accuracy": 0.8,
                "precision": 0.79,
                "recall": 0.8,
                "f1_score": 0.78,
                "confusion_matrix": [[1]],
            },
            {
                "model_name": "SVM",
                "accuracy": 0.75,
                "precision": 0.74,
                "recall": 0.75,
                "f1_score": 0.73,
                "confusion_matrix": [[1]],
            },
        ]
    )
    captured = capsys.readouterr()
    assert "Model Comparison" in captured.out
    assert "RF" in captured.out
    assert "SVM" in captured.out

