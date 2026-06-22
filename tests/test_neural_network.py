"""Tests for ThreatClassifier network behavior and summary output."""

import torch

from ml.neural_network import ThreatClassifier


def test_forward_pass_shape():
    model = ThreatClassifier(input_size=8)
    x = torch.randn(5, 8)
    out = model(x)
    assert out.shape == (5, 4)


def test_get_model_summary_returns_dict():
    model = ThreatClassifier(input_size=6)
    summary = model.get_model_summary()
    assert isinstance(summary, dict)
    assert "layer_count" in summary
    assert "parameter_count" in summary
    assert summary["layer_count"] > 0
    assert summary["parameter_count"] > 0

