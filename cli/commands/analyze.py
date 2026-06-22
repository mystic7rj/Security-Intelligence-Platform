"""CLI commands for model analysis, prediction, and correlation."""

from __future__ import annotations

import click
from rich.console import Console
from rich.table import Table

from cli.dashboard import ThreatDashboard
from correlation.alert_manager import AlertManager
from correlation.engine import CorrelationEngine
from correlation.impact_analyzer import ImpactAnalyzer
from mapping.normalizer import ThreatRecord
from ml.prediction_pipeline import PredictionPipeline
from ml.train import main as train_main
from storage.threat_store import ThreatStore


@click.group()
@click.pass_context
def analyze(ctx: click.Context) -> None:
    """Run model and correlation analysis."""
    _ = ctx


@analyze.command("train")
def analyze_train() -> None:
    """Train models and print model comparison."""
    console = Console()
    try:
        train_main()
        console.print("Training completed. Check saved evaluation report for full comparison.")
    except Exception as exc:
        console.print(f"Training failed: {exc}")


@analyze.command("predict")
@click.option("--record-id", required=True, type=str)
def analyze_predict(record_id: str) -> None:
    """Predict one threat record by id."""
    console = Console()
    try:
        store = ThreatStore()
        record = store.get_by_id(record_id)
        if record is None:
            console.print(f"Record not found: {record_id}")
            return
        result = PredictionPipeline().predict(record)
        table = Table(title="Prediction Result")
        table.add_column("Record ID")
        table.add_column("Predicted Label")
        table.add_column("Confidence")
        table.add_column("Model")
        table.add_row(
            result.record_id,
            result.predicted_label,
            f"{result.confidence_score:.2f}",
            result.model_used,
        )
        console.print(table)
    except Exception as exc:
        console.print(f"Prediction failed: {exc}")


@analyze.command("correlate")
def analyze_correlate() -> None:
    """Run correlation and alerting summary."""
    console = Console()
    dashboard = ThreatDashboard(console=console)
    try:
        records = ThreatStore().get_all()
        groups = CorrelationEngine().correlate(records)
        assessments = ImpactAnalyzer().analyze_all(groups)
        alerts = AlertManager().create_alerts(assessments)

        dashboard.render_correlation_groups(groups)
        dashboard.render_alerts(alerts)
        console.print(
            f"Correlation complete: groups={len(groups)}, alerts={len(alerts)}"
        )
    except Exception as exc:
        console.print(f"Correlation failed: {exc}")

