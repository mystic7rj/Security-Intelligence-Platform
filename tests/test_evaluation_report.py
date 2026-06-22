"""Tests for EvaluationReport model storage and JSON export."""

import json

from ml.evaluation_report import EvaluationReport


def test_add_model_stores_correctly():
    report = EvaluationReport()
    y_true = [0, 1, 2, 3]
    y_pred = [0, 1, 1, 3]

    report.add_model("NN", y_true, y_pred)
    generated = report.generate_report()

    assert len(generated) == 1
    assert generated[0]["model_name"] == "NN"
    assert "per_class_f1" in generated[0]


def test_save_report_creates_file(tmp_path):
    report = EvaluationReport()
    report.add_model("RF", [0, 1, 2, 3], [0, 1, 2, 2])

    output_path = tmp_path / "evaluation_report.json"
    saved_path = report.save_report(str(output_path))

    assert saved_path.exists()
    with open(saved_path, "r", encoding="utf-8") as fh:
        payload = json.load(fh)
    assert isinstance(payload, list)
    assert payload[0]["model_name"] == "RF"

