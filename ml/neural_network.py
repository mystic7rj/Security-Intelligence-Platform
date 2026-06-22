"""PyTorch neural-network classifier for threat severity prediction."""

from __future__ import annotations

import torch
from torch import nn

from config.settings import get_settings

OUTPUT_CLASSES = 4


class ThreatClassifier(nn.Module):
    """Feed-forward threat classifier with configurable hidden layers."""

    def __init__(self, input_size: int) -> None:
        super().__init__()
        if input_size <= 0:
            raise ValueError("input_size must be a positive integer.")

        settings = get_settings()
        hidden_layers = settings.NN_HIDDEN_LAYERS
        if not isinstance(hidden_layers, list) or not hidden_layers:
            raise ValueError("NN_HIDDEN_LAYERS must be a non-empty list of ints.")
        if any((not isinstance(size, int) or size <= 0) for size in hidden_layers):
            raise ValueError("NN_HIDDEN_LAYERS must contain positive integers only.")

        layers: list[nn.Module] = []
        prev_size = input_size
        for hidden_size in hidden_layers:
            layers.append(nn.Linear(prev_size, hidden_size))
            layers.append(nn.ReLU())
            layers.append(nn.Dropout(p=float(settings.NN_DROPOUT_RATE)))
            prev_size = hidden_size
        layers.append(nn.Linear(prev_size, OUTPUT_CLASSES))

        self.network = nn.Sequential(*layers)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        """Forward pass through classifier network."""
        return self.network(x)

    def get_model_summary(self) -> dict[str, int]:
        """Return compact model summary metrics."""
        param_count = sum(param.numel() for param in self.parameters())
        layer_count = len(list(self.network))
        return {"layer_count": int(layer_count), "parameter_count": int(param_count)}

