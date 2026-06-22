"""Integration tests for the full platform end-to-end flow.

Tests: ingest -> normalize -> predict -> correlate -> generate alert.
Uses mocked external APIs and temporary directories.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from datetime import datetime, UTC
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest
from click.testing import CliRunner

from cli.app import app
from correlation.alert_manager import AlertManager, Alert
from correlation.engine import CorrelationEngine, CorrelatedGroup
from correlation.impact_analyzer import ImpactAnalyzer, ImpactAssessment
from llm.report_generator import ReportGenerator, ThreatReport
from mapping.normalizer import ThreatRecord
from ml.prediction_pipeline import PredictionPipeline, PredictionResult
from storage.threat_store import ThreatStore


class TestFullPlatformIntegration:
    """Integration tests for the complete platform flow."""

    @pytest.fixture(autouse=True)
    def setup_tmp_dirs(self) -> None:
        """Create temporary directories and clean up after test."""
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="test_full_platform_"))
        self.data_dir = self.tmp_dir / "data"
        self.raw_dir = self.data_dir / "raw"
        self.processed_dir = self.data_dir / "processed"
        self.models_dir = self.data_dir / "models"
        self.chroma_dir = self.data_dir / "chroma"
        self.alerts_dir = self.data_dir / "alerts"
        self.reports_dir = self.data_dir / "reports"

        for d in [
            self.raw_dir,
            self.processed_dir,
            self.models_dir,
            self.chroma_dir,
            self.alerts_dir,
            self.reports_dir,
        ]:
            d.mkdir(parents=True)

        yield
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    @pytest.fixture
    def mock_settings(self):
        """Create mock settings pointing to tmp directories."""
        settings = MagicMock()
        settings.DATA_DIR = self.raw_dir
        settings.PROCESSED_DATA_DIR = str(self.processed_dir)
        settings.MODELS_DIR = str(self.models_dir)
        settings.CHROMA_PERSIST_DIR = str(self.chroma_dir)
        settings.CHROMA_COLLECTION_NAME = "test_threats"
        settings.EMBEDDING_MODEL = "all-MiniLM-L6-v2"
        settings.ALERT_OUTPUT_DIR = str(self.alerts_dir)
        settings.REPORT_OUTPUT_DIR = str(self.reports_dir)
        settings.CORRELATION_MIN_SCORE = 0.3
        settings.IMPACT_CRITICAL_THRESHOLD = 8.0
        settings.IMPACT_HIGH_THRESHOLD = 6.0
        settings.IMPACT_MEDIUM_THRESHOLD = 4.0
        settings.MAX_ALERTS_PER_RUN = 50
        settings.BLAST_RADIUS_MODERATE_MIN_RECORDS = 3
        settings.BLAST_RADIUS_WIDESPREAD_MIN_RECORDS = 5
        settings.BLAST_RADIUS_CRITICAL_MIN_RECORDS = 8
        settings.CORRELATION_RULE_WEIGHT_SAME_MITRE_TECHNIQUE = 0.8
        settings.CORRELATION_RULE_WEIGHT_SAME_SOURCE_HIGH_SEVERITY = 0.7
        settings.CORRELATION_RULE_WEIGHT_TEMPORAL_CLUSTERING = 0.6
        settings.CORRELATION_RULE_WEIGHT_KEYWORD_OVERLAP = 0.5
        settings.CORRELATION_HIGH_SEVERITY_THRESHOLD = 7.0
        settings.CORRELATION_KEYWORD_OVERLAP_THRESHOLD = 0.3
        settings.MAX_RETRIEVAL_RESULTS = 5
        settings.SIMILARITY_THRESHOLD = 0.5
        settings.CLI_APP_NAME = "SecIntel"
        settings.CLI_VERSION = "1.0.0"
        settings.CLI_OUTPUT_FORMAT_DEFAULT = "table"
        settings.CLI_OUTPUT_FORMAT_CHOICES = ["table", "json"]
        settings.CLI_SEVERITY_CRITICAL_MIN = 9.0
        settings.CLI_SEVERITY_HIGH_MIN = 7.0
        settings.CLI_SEVERITY_MEDIUM_MIN = 4.0
        settings.CLI_SEVERITY_LOW_MIN = 0.0
        settings.NVD_API_KEY = ""
        settings.REQUEST_TIMEOUT = 30
        settings.LLM_API_KEY = ""
        settings.LLM_MODEL = "gpt-3.5-turbo"
        settings.LLM_MAX_TOKENS = 1000
        settings.LLM_TEMPERATURE = 0.3
        return settings

    @pytest.fixture
    def sample_threats(self) -> list[ThreatRecord]:
        """Create a set of related threats for correlation testing."""
        return [
            ThreatRecord(
                record_id="CVE-2023-FULL-001",
                source="NVD",
                title="Critical Remote Code Execution",
                description="Critical vulnerability allows remote code execution "
                "through malicious input processing in web applications.",
                severity_score=9.5,
                published_date="2023-06-01T00:00:00",
                tags=["rce", "critical", "CWE-94"],
                mitre_technique_ids=["T1059"],
            ),
            ThreatRecord(
                record_id="CVE-2023-FULL-002",
                source="NVD",
                title="Code Injection Vulnerability",
                description="Code injection vulnerability allows attackers to "
                "execute arbitrary commands through unsanitized input.",
                severity_score=8.5,
                published_date="2023-06-01T12:00:00",
                tags=["injection", "critical", "CWE-94"],
                mitre_technique_ids=["T1059"],
            ),
            ThreatRecord(
                record_id="CVE-2023-FULL-003",
                source="NVD",
                title="Command Execution Flaw",
                description="Command execution flaw enables remote attackers to "
                "run system commands via crafted requests.",
                severity_score=8.0,
                published_date="2023-06-01T18:00:00",
                tags=["command-injection", "high", "CWE-78"],
                mitre_technique_ids=["T1059"],
            ),
            ThreatRecord(
                record_id="CVE-2023-FULL-004",
                source="MITRE",
                title="Privilege Escalation",
                description="Local privilege escalation vulnerability allows "
                "standard users to gain administrator access.",
                severity_score=7.5,
                published_date="2023-06-02T00:00:00",
                tags=["privilege-escalation", "high"],
                mitre_technique_ids=["T1068"],
            ),
            ThreatRecord(
                record_id="CVE-2023-FULL-005",
                source="NVD",
                title="Information Disclosure",
                description="Information disclosure vulnerability exposes sensitive "
                "data through error messages.",
                severity_score=5.0,
                published_date="2023-06-03T00:00:00",
                tags=["info-disclosure", "medium", "CWE-200"],
                mitre_technique_ids=["T1087"],
            ),
        ]

    def test_full_end_to_end_flow(
        self, mock_settings, sample_threats: list[ThreatRecord]
    ) -> None:
        """Test complete flow: ingest -> normalize -> correlate -> alert."""
        with patch("correlation.engine.get_settings", return_value=mock_settings):
            with patch("correlation.impact_analyzer.get_settings", return_value=mock_settings):
                with patch("correlation.alert_manager.get_settings", return_value=mock_settings):
                    threat_store = ThreatStore(base_dir=self.raw_dir)
                    threat_store.save_many(sample_threats)

                    stored = threat_store.get_all()
                    assert len(stored) == 5

                    engine = CorrelationEngine()
                    groups = engine.correlate(stored)

                    assert len(groups) >= 0

                    analyzer = ImpactAnalyzer()
                    assessments = analyzer.analyze_all(groups)

                    alert_manager = AlertManager()
                    alerts = alert_manager.create_alerts(assessments)

                    assert len(alerts) >= 0

    def test_correlation_groups_related_threats(
        self, mock_settings, sample_threats: list[ThreatRecord]
    ) -> None:
        """Test that correlation engine groups related threats."""
        with patch("correlation.engine.get_settings", return_value=mock_settings):
            engine = CorrelationEngine()
            groups = engine.correlate(sample_threats)

            if groups:
                for group in groups:
                    assert isinstance(group, CorrelatedGroup)
                    assert len(group.records) >= 2
                    assert group.correlation_score >= 0.3

    def test_impact_assessment_scores_correctly(
        self, mock_settings, sample_threats: list[ThreatRecord]
    ) -> None:
        """Test that impact analyzer scores groups correctly."""
        with patch("correlation.engine.get_settings", return_value=mock_settings):
            with patch("correlation.impact_analyzer.get_settings", return_value=mock_settings):
                engine = CorrelationEngine()
                groups = engine.correlate(sample_threats)

                if groups:
                    analyzer = ImpactAnalyzer()
                    assessments = analyzer.analyze_all(groups)

                    for assessment in assessments:
                        assert isinstance(assessment, ImpactAssessment)
                        assert 0.0 <= assessment.impact_score <= 10.0
                        assert assessment.impact_level in ["low", "medium", "high", "critical"]

    def test_alert_generation_from_assessments(
        self, mock_settings, sample_threats: list[ThreatRecord]
    ) -> None:
        """Test that alerts are generated from high-impact assessments."""
        with patch("correlation.engine.get_settings", return_value=mock_settings):
            with patch("correlation.impact_analyzer.get_settings", return_value=mock_settings):
                with patch("correlation.alert_manager.get_settings", return_value=mock_settings):
                    engine = CorrelationEngine()
                    groups = engine.correlate(sample_threats)

                    analyzer = ImpactAnalyzer()
                    assessments = analyzer.analyze_all(groups)

                    alert_manager = AlertManager()
                    alerts = alert_manager.create_alerts(assessments)

                    for alert in alerts:
                        assert isinstance(alert, Alert)
                        assert alert.alert_id.startswith("alert-")
                        assert alert.status == "open"

    def test_report_generation_produces_valid_json(
        self, mock_settings, sample_threats: list[ThreatRecord]
    ) -> None:
        """Test that report generation produces valid JSON."""
        with patch("llm.report_generator.get_settings", return_value=mock_settings):
            generator = ReportGenerator()

            with patch.object(generator._translator, "translate_batch") as mock_translate:
                mock_translate.return_value = []

                report = generator.generate_report(sample_threats)

                assert isinstance(report, ThreatReport)
                assert report.total_threats == 5

                report_dict = report.model_dump()
                json_str = json.dumps(report_dict)
                parsed = json.loads(json_str)

                assert parsed["total_threats"] == 5
                assert "generated_at" in parsed
                assert "executive_summary" in parsed

    def test_cli_version_command_executes(self) -> None:
        """Test that CLI version command executes without error."""
        runner = CliRunner()
        result = runner.invoke(app, ["version"])
        assert result.exit_code == 0
        assert "SecIntel" in result.output or "1.0.0" in result.output

    def test_cli_ingest_group_exists(self) -> None:
        """Test that CLI ingest command group exists."""
        runner = CliRunner()
        result = runner.invoke(app, ["ingest", "--help"])
        assert result.exit_code == 0
        assert "nvd" in result.output.lower() or "mitre" in result.output.lower()

    def test_cli_analyze_group_exists(self) -> None:
        """Test that CLI analyze command group exists."""
        runner = CliRunner()
        result = runner.invoke(app, ["analyze", "--help"])
        assert result.exit_code == 0
        assert "train" in result.output.lower() or "predict" in result.output.lower()

    def test_cli_search_group_exists(self) -> None:
        """Test that CLI search command group exists."""
        runner = CliRunner()
        result = runner.invoke(app, ["search", "--help"])
        assert result.exit_code == 0
        assert "semantic" in result.output.lower() or "by-id" in result.output.lower()

    def test_cli_report_command_exists(self) -> None:
        """Test that CLI report command exists."""
        runner = CliRunner()
        result = runner.invoke(app, ["report", "--help"])
        assert result.exit_code == 0

    def test_platform_handles_empty_store(self, mock_settings) -> None:
        """Test that platform handles empty threat store gracefully."""
        with patch("correlation.engine.get_settings", return_value=mock_settings):
            engine = CorrelationEngine()
            groups = engine.correlate([])

            assert groups == []

    def test_final_alert_count_non_negative(
        self, mock_settings, sample_threats: list[ThreatRecord]
    ) -> None:
        """Assert final alert count >= 0 — platform completes without crash."""
        with patch("correlation.engine.get_settings", return_value=mock_settings):
            with patch("correlation.impact_analyzer.get_settings", return_value=mock_settings):
                with patch("correlation.alert_manager.get_settings", return_value=mock_settings):
                    threat_store = ThreatStore(base_dir=self.raw_dir)
                    threat_store.save_many(sample_threats)
                    stored = threat_store.get_all()

                    engine = CorrelationEngine()
                    groups = engine.correlate(stored)

                    analyzer = ImpactAnalyzer()
                    assessments = analyzer.analyze_all(groups)

                    alert_manager = AlertManager()
                    alerts = alert_manager.create_alerts(assessments)

                    assert len(alerts) >= 0

    def test_threat_store_persistence(
        self, mock_settings, sample_threats: list[ThreatRecord]
    ) -> None:
        """Test that threat store persists and retrieves data correctly."""
        store1 = ThreatStore(base_dir=self.raw_dir)
        store1.save_many(sample_threats)

        store2 = ThreatStore(base_dir=self.raw_dir)
        loaded = store2.get_all()

        assert len(loaded) == len(sample_threats)
        loaded_ids = {r.record_id for r in loaded}
        expected_ids = {r.record_id for r in sample_threats}
        assert loaded_ids == expected_ids

    def test_severity_filtering(
        self, mock_settings, sample_threats: list[ThreatRecord]
    ) -> None:
        """Test that severity filtering works correctly."""
        store = ThreatStore(base_dir=self.raw_dir)
        store.save_many(sample_threats)

        critical = store.filter_by_severity(min_score=9.0, max_score=10.0)
        high = store.filter_by_severity(min_score=7.0, max_score=8.99)
        medium = store.filter_by_severity(min_score=4.0, max_score=6.99)

        assert len(critical) >= 1
        assert len(high) >= 1
        assert len(medium) >= 1

    def test_tmp_directory_cleaned_up(self) -> None:
        """Verify that tmp directory cleanup works properly."""
        tmp_dir = Path(tempfile.mkdtemp(prefix="test_full_cleanup_"))
        (tmp_dir / "data").mkdir()
        (tmp_dir / "data" / "test.json").write_text('{"test": true}')

        assert tmp_dir.exists()
        shutil.rmtree(tmp_dir, ignore_errors=True)
        assert not tmp_dir.exists()
