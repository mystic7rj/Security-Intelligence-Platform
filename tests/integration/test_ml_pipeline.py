"""Integration tests for the ML pipeline.

Tests the full flow: dataset_builder -> preprocessor -> train RF -> evaluate -> save.
Uses synthetic data — no real data needed.
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock

import numpy as np
import pandas as pd
import pytest

from features.dataset_builder import build_dataset, save_dataset
from mapping.normalizer import ThreatRecord
from ml.evaluator import evaluate
from ml.model_registry import save_model, load_latest_model, list_models
from ml.prediction_pipeline import PredictionPipeline, PredictionResult
from ml.preprocessor import prepare_features, split_data, vectorize_and_scale
from ml.random_forest import RandomForestModel


class TestMLPipelineIntegration:
    """Integration tests for the full ML pipeline."""

    @pytest.fixture(autouse=True)
    def setup_tmp_dirs(self) -> None:
        """Create temporary directories and clean up after test."""
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="test_ml_"))
        self.models_dir = self.tmp_dir / "models"
        self.processed_dir = self.tmp_dir / "processed"
        self.data_dir = self.tmp_dir / "data" / "raw"
        self.models_dir.mkdir(parents=True)
        self.processed_dir.mkdir(parents=True)
        self.data_dir.mkdir(parents=True)
        yield
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    @pytest.fixture
    def synthetic_records(self) -> list[ThreatRecord]:
        """Create synthetic ThreatRecords for testing."""
        records = []
        for i in range(20):
            severity = (i % 4) * 2.5 + 1.0  # 1.0, 3.5, 6.0, 8.5
            records.append(
                ThreatRecord(
                    record_id=f"SYNTH-{i:04d}",
                    source="SYNTHETIC",
                    title=f"Synthetic Threat {i}",
                    description=f"This is a synthetic threat description for testing purposes. "
                    f"It contains keywords like malware, ransomware, and vulnerability. "
                    f"CVE-2023-{i:04d} reference. https://example.com/threat/{i}",
                    severity_score=severity,
                    published_date="2023-06-01T00:00:00",
                    tags=[f"tag-{i % 5}", "synthetic"],
                    mitre_technique_ids=[f"T{1000 + i % 10}"],
                )
            )
        return records

    @pytest.fixture
    def synthetic_dataset(self) -> pd.DataFrame:
        """Create a synthetic feature dataset."""
        np.random.seed(42)
        n_samples = 100
        labels = ["low", "medium", "high", "critical"]

        data = {
            "word_count": np.random.randint(10, 200, n_samples),
            "unique_word_count": np.random.randint(5, 100, n_samples),
            "avg_word_length": np.random.uniform(3, 8, n_samples),
            "has_cve_reference": np.random.randint(0, 2, n_samples),
            "has_ip_address": np.random.randint(0, 2, n_samples),
            "has_url": np.random.randint(0, 2, n_samples),
            "description_length": np.random.randint(50, 500, n_samples),
            "keyword_density": np.random.uniform(0, 0.5, n_samples),
            "severity_score": np.random.uniform(0, 10, n_samples),
            "has_severity": np.random.randint(0, 2, n_samples),
            "mitre_technique_count": np.random.randint(0, 5, n_samples),
            "has_mitre_mapping": np.random.randint(0, 2, n_samples),
            "tag_count": np.random.randint(0, 10, n_samples),
            "source_encoded": np.random.randint(0, 3, n_samples),
            "is_recent": np.random.randint(0, 2, n_samples),
            "severity_label": [labels[i % 4] for i in range(n_samples)],
        }
        return pd.DataFrame(data)

    def test_full_ml_pipeline_train_and_evaluate(
        self, synthetic_dataset: pd.DataFrame
    ) -> None:
        """Test full training pipeline from dataset to evaluation."""
        X, y = prepare_features(synthetic_dataset)
        X_train, X_test, y_train, y_test = split_data(X, y)
        X_train_scaled, X_test_scaled, scaler, _ = vectorize_and_scale(X_train, X_test)

        model = RandomForestModel()
        model.train(X_train_scaled, y_train)

        predictions = model.predict(X_test_scaled)

        assert len(predictions) == len(y_test)
        assert all(pred in [0, 1, 2, 3] for pred in predictions)

        results = evaluate(y_test, predictions, "RandomForest")
        assert "accuracy" in results
        assert "f1_score" in results
        assert results["accuracy"] >= 0.0
        assert results["accuracy"] <= 1.0

    def test_model_save_and_load(self, synthetic_dataset: pd.DataFrame) -> None:
        """Test that trained model can be saved and reloaded."""
        X, y = prepare_features(synthetic_dataset)
        X_train, X_test, y_train, y_test = split_data(X, y)
        X_train_scaled, X_test_scaled, scaler, _ = vectorize_and_scale(X_train, X_test)

        model = RandomForestModel()
        model.train(X_train_scaled, y_train)

        with patch("ml.model_registry._models_dir", return_value=self.models_dir):
            saved_path = save_model(
                model.model,
                "test_random_forest",
                {"model_type": "RandomForestClassifier", "test": True},
            )

            assert saved_path.exists()
            assert saved_path.suffix == ".pkl"

            loaded_model = load_latest_model("test_random_forest")

            original_preds = model.predict(X_test_scaled)
            loaded_preds = loaded_model.predict(X_test_scaled)

            assert np.array_equal(original_preds, loaded_preds)

    def test_model_registry_lists_models(self, synthetic_dataset: pd.DataFrame) -> None:
        """Test that model registry correctly lists saved models."""
        X, y = prepare_features(synthetic_dataset)
        X_train, X_test, y_train, y_test = split_data(X, y)
        X_train_scaled, _, scaler, _ = vectorize_and_scale(X_train, X_test)

        model = RandomForestModel()
        model.train(X_train_scaled, y_train)

        with patch("ml.model_registry._models_dir", return_value=self.models_dir):
            save_model(model.model, "listed_model", {"test": True})

            models = list_models()
            assert len(models) >= 1
            model_entry = models[-1]
            assert "model_file" in model_entry
            assert "metadata" in model_entry

    def test_prediction_pipeline_returns_valid_result(
        self, synthetic_dataset: pd.DataFrame, synthetic_records: list[ThreatRecord]
    ) -> None:
        """Test that PredictionPipeline returns valid PredictionResult."""
        X, y = prepare_features(synthetic_dataset)
        X_train, X_test, y_train, y_test = split_data(X, y)
        X_train_scaled, X_test_scaled, scaler, _ = vectorize_and_scale(X_train, X_test)

        model = RandomForestModel()
        model.train(X_train_scaled, y_train)

        with patch("ml.model_registry._models_dir", return_value=self.models_dir):
            from ml.model_registry import save_scaler
            save_model(model.model, "random_forest", {"test": True})
            save_scaler(scaler, "standard_scaler")

            with patch("ml.model_selector.ModelSelector.get_best_model", return_value="random_forest"):
                with patch("ml.model_selector.ModelSelector.load_model", return_value=model.model):
                    with patch("ml.model_registry.get_latest_scaler", return_value=scaler):
                        pipeline = PredictionPipeline(model_name="random_forest")
                        record = synthetic_records[0]
                        result = pipeline.predict(record)

                        assert isinstance(result, PredictionResult)
                        assert result.record_id == record.record_id
                        assert result.predicted_label in ["low", "medium", "high", "critical"]
                        assert 0.0 <= result.confidence_score <= 1.0
                        assert result.timestamp

    def test_feature_preparation_handles_edge_cases(self) -> None:
        """Test that feature preparation handles edge cases."""
        edge_case_data = {
            "word_count": [0, 100],
            "unique_word_count": [0, 50],
            "avg_word_length": [0.0, 5.0],
            "has_cve_reference": [0, 1],
            "has_ip_address": [0, 1],
            "has_url": [0, 1],
            "description_length": [0, 200],
            "keyword_density": [0.0, 0.3],
            "severity_score": [0.0, 10.0],
            "has_severity": [0, 1],
            "mitre_technique_count": [0, 3],
            "has_mitre_mapping": [0, 1],
            "tag_count": [0, 5],
            "source_encoded": [0, 1],
            "is_recent": [0, 1],
            "severity_label": ["low", "critical"],
        }
        df = pd.DataFrame(edge_case_data)

        X, y = prepare_features(df)

        assert len(X) == 2
        assert len(y) == 2
        assert 0 in y.values
        assert 3 in y.values

    def test_dataset_save_creates_files(self, synthetic_dataset: pd.DataFrame) -> None:
        """Test that save_dataset creates CSV and JSON files."""
        with patch("features.dataset_builder.get_settings") as mock_settings:
            mock_settings.return_value.PROCESSED_DATA_DIR = str(self.processed_dir)
            mock_settings.return_value.MAX_FEATURES = 100

            csv_path, json_path = save_dataset(synthetic_dataset)

            assert Path(csv_path).exists()
            assert Path(json_path).exists()

            loaded_df = pd.read_csv(csv_path)
            assert len(loaded_df) == len(synthetic_dataset)

    def test_scaler_preserves_feature_distribution(
        self, synthetic_dataset: pd.DataFrame
    ) -> None:
        """Test that scaling preserves feature distribution characteristics."""
        X, y = prepare_features(synthetic_dataset)
        X_train, X_test, y_train, y_test = split_data(X, y)
        X_train_scaled, X_test_scaled, scaler, _ = vectorize_and_scale(X_train, X_test)

        assert X_train_scaled.shape == X_train.shape
        assert X_test_scaled.shape == X_test.shape

        train_mean = np.mean(X_train_scaled, axis=0)
        assert all(abs(m) < 1.0 for m in train_mean)

    def test_tmp_directory_cleaned_up(self) -> None:
        """Verify that tmp directory cleanup works properly."""
        tmp_dir = Path(tempfile.mkdtemp(prefix="test_ml_cleanup_"))
        (tmp_dir / "test_model.pkl").write_bytes(b"test")

        assert tmp_dir.exists()
        shutil.rmtree(tmp_dir, ignore_errors=True)
        assert not tmp_dir.exists()
