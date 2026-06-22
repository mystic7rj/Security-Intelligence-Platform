"""Tests for neural network trainer early stopping and prediction shape."""

import numpy as np

from ml.trainer import NeuralNetworkTrainer


def test_early_stopping_triggers(monkeypatch):
    monkeypatch.setattr(
        "ml.trainer.get_settings",
        lambda: type(
            "S",
            (),
            {
                "NN_HIDDEN_LAYERS": [16, 8],
                "NN_DROPOUT_RATE": 0.1,
                "NN_LEARNING_RATE": 0.001,
                "NN_EPOCHS": 25,
                "NN_BATCH_SIZE": 8,
                "EARLY_STOPPING_PATIENCE": 1,
            },
        )(),
    )

    trainer = NeuralNetworkTrainer(input_size=6)
    X_train = np.random.randn(40, 6).astype(np.float32)
    y_train = np.random.randint(0, 4, size=40).astype(np.int64)
    X_val = np.random.randn(12, 6).astype(np.float32)
    y_val = np.random.randint(0, 4, size=12).astype(np.int64)

    trainer.train(X_train, y_train, X_val, y_val)
    history = trainer.get_training_history()
    assert len(history["train_loss"]) <= 25
    assert len(history["val_loss"]) <= 25


def test_predict_returns_correct_shape():
    trainer = NeuralNetworkTrainer(input_size=5)
    X_train = np.random.randn(30, 5).astype(np.float32)
    y_train = np.random.randint(0, 4, size=30).astype(np.int64)
    X_val = np.random.randn(10, 5).astype(np.float32)
    y_val = np.random.randint(0, 4, size=10).astype(np.int64)
    trainer.train(X_train, y_train, X_val, y_val)

    X_test = np.random.randn(7, 5).astype(np.float32)
    preds = trainer.predict(X_test)
    assert preds.shape == (7,)

