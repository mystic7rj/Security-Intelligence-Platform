"""Neural network training loop with early stopping and prediction helpers."""

from __future__ import annotations

import logging

import numpy as np
import torch
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from config.settings import get_settings
from ml.neural_network import ThreatClassifier

logger = logging.getLogger(__name__)


class NeuralNetworkTrainer:
    """Trainer wrapper that hides tensor internals from callers."""

    def __init__(self, input_size: int) -> None:
        self._settings = get_settings()
        self._model = ThreatClassifier(input_size=input_size)
        self._criterion = nn.CrossEntropyLoss()
        self._optimizer = torch.optim.Adam(
            self._model.parameters(),
            lr=float(self._settings.NN_LEARNING_RATE),
        )
        self._history: dict[str, list[float]] = {"train_loss": [], "val_loss": []}

    def train(self, X_train, y_train, X_val, y_val) -> None:
        """Train model using early stopping on validation loss."""
        X_train_np = np.asarray(X_train, dtype=np.float32)
        y_train_np = np.asarray(y_train, dtype=np.int64)
        X_val_np = np.asarray(X_val, dtype=np.float32)
        y_val_np = np.asarray(y_val, dtype=np.int64)

        if X_train_np.ndim != 2 or X_val_np.ndim != 2:
            raise ValueError("X_train and X_val must be 2D arrays.")
        if y_train_np.ndim != 1 or y_val_np.ndim != 1:
            raise ValueError("y_train and y_val must be 1D arrays.")
        if X_train_np.shape[0] != y_train_np.shape[0]:
            raise ValueError("X_train and y_train row count mismatch.")
        if X_val_np.shape[0] != y_val_np.shape[0]:
            raise ValueError("X_val and y_val row count mismatch.")
        if X_train_np.shape[1] != X_val_np.shape[1]:
            raise ValueError("X_train and X_val must have the same feature width.")

        train_dataset = TensorDataset(
            torch.from_numpy(X_train_np),
            torch.from_numpy(y_train_np),
        )
        train_loader = DataLoader(
            train_dataset,
            batch_size=int(self._settings.NN_BATCH_SIZE),
            shuffle=True,
        )
        X_val_tensor = torch.from_numpy(X_val_np)
        y_val_tensor = torch.from_numpy(y_val_np)

        best_val_loss = float("inf")
        epochs_without_improvement = 0

        for epoch in range(int(self._settings.NN_EPOCHS)):
            self._model.train()
            batch_losses: list[float] = []
            for batch_X, batch_y in train_loader:
                self._optimizer.zero_grad()
                logits = self._model(batch_X)
                loss = self._criterion(logits, batch_y)
                loss.backward()
                self._optimizer.step()
                batch_losses.append(float(loss.item()))

            train_loss = float(np.mean(batch_losses)) if batch_losses else 0.0

            self._model.eval()
            with torch.no_grad():
                val_logits = self._model(X_val_tensor)
                val_loss = float(self._criterion(val_logits, y_val_tensor).item())

            self._history["train_loss"].append(train_loss)
            self._history["val_loss"].append(val_loss)

            if epoch % 10 == 0:
                logger.info(
                    "Epoch %d | train_loss=%.6f | val_loss=%.6f",
                    epoch + 1,
                    train_loss,
                    val_loss,
                )

            if val_loss < best_val_loss:
                best_val_loss = val_loss
                epochs_without_improvement = 0
            else:
                epochs_without_improvement += 1
                if epochs_without_improvement >= int(self._settings.EARLY_STOPPING_PATIENCE):
                    logger.info("Early stopping triggered at epoch %d.", epoch + 1)
                    break

    def predict(self, X) -> np.ndarray:
        """Predict class labels as a numpy array."""
        X_np = np.asarray(X, dtype=np.float32)
        if X_np.ndim != 2:
            raise ValueError("Prediction input X must be a 2D array.")

        self._model.eval()
        with torch.no_grad():
            logits = self._model(torch.from_numpy(X_np))
            predictions = torch.argmax(logits, dim=1)
        return predictions.detach().cpu().numpy()

    def get_training_history(self) -> dict[str, list[float]]:
        """Return train/validation loss curves."""
        return {
            "train_loss": list(self._history["train_loss"]),
            "val_loss": list(self._history["val_loss"]),
        }

    @property
    def model(self) -> ThreatClassifier:
        """Expose underlying model for persistence."""
        return self._model

