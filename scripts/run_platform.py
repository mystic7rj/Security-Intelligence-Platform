"""Run the full Security Intelligence Platform pipeline.

Single script that runs the platform end-to-end:
1. Health check
2. Ingest (NVD + MITRE)
3. Build feature dataset
4. Train models
5. Build vector index
6. Run correlation
7. Generate report

Usage: python -m scripts.run_platform
"""

from __future__ import annotations

import logging
import sys
from datetime import datetime, timedelta, UTC
from pathlib import Path

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.panel import Panel

from runtime_utils import force_utf8_output

force_utf8_output()

console = Console()


def setup_logging() -> None:
    """Configure logging for the platform run."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        handlers=[logging.StreamHandler()],
    )


def run_health_check() -> bool:
    """Run health check and return success status."""
    try:
        from scripts.health_check import run_health_check as health_check
        exit_code = health_check()
        return exit_code == 0
    except ImportError:
        console.print("[yellow]Health check module not found, skipping...[/yellow]")
        return True
    except Exception as e:
        console.print(f"[red]Health check failed: {e}[/red]")
        return False


def run_ingest_nvd() -> bool:
    """Run NVD ingestion pipeline."""
    try:
        from config.settings import get_settings
        from etl.cve_pipeline import CVEPipeline
        from ingestion.nvd_client import NVDClient
        from ingestion.mitre_client import MitreClient
        from storage.local_store import LocalStore
        from storage.threat_store import ThreatStore

        settings = get_settings()
        client = NVDClient(api_key=settings.NVD_API_KEY, timeout=settings.REQUEST_TIMEOUT)

        try:
            end_date = datetime.now(UTC)
            start_date = end_date - timedelta(days=7)
            store = LocalStore(settings.DATA_DIR)
            threat_store = ThreatStore()
            mitre_client = MitreClient()

            pipeline = CVEPipeline(
                nvd_client=client,
                store=store,
                start_date=start_date,
                end_date=end_date,
                threat_store=threat_store,
                mitre_techniques=mitre_client.get_all_techniques(),
            )
            result = pipeline.run()
            console.print(f"  Ingested {len(result)} CVE records")
            return True
        finally:
            client.close()
    except Exception as e:
        console.print(f"[red]NVD ingestion failed: {e}[/red]")
        return False


def run_ingest_mitre() -> bool:
    """Run MITRE ingestion pipeline."""
    try:
        from etl.mitre_pipeline import MitrePipeline
        from ingestion.mitre_client import MitreClient
        from storage.threat_store import ThreatStore

        pipeline = MitrePipeline(
            mitre_client=MitreClient(),
            threat_store=ThreatStore(),
        )
        result = pipeline.run()
        console.print(f"  Ingested {len(result)} MITRE techniques")
        return True
    except Exception as e:
        console.print(f"[red]MITRE ingestion failed: {e}[/red]")
        return False


def run_build_dataset() -> bool:
    """Build feature dataset from threat records."""
    try:
        from features.dataset_builder import build_dataset, save_dataset

        dataset = build_dataset()
        if dataset.empty:
            console.print("[yellow]  No records to build dataset from[/yellow]")
            return True

        csv_path, json_path = save_dataset(dataset)
        console.print(f"  Built dataset with {len(dataset)} rows")
        return True
    except Exception as e:
        console.print(f"[red]Dataset build failed: {e}[/red]")
        return False


def run_train_models() -> bool:
    """Train ML models."""
    try:
        from ml.train import main as train_main
        train_main()
        console.print("  Models trained and saved")
        return True
    except FileNotFoundError as e:
        console.print(f"[yellow]  Training skipped: {e}[/yellow]")
        return True
    except ValueError as e:
        if "empty" in str(e).lower() or "no feature" in str(e).lower():
            console.print(f"[yellow]  Training skipped (no data): {e}[/yellow]")
            return True
        console.print(f"[red]Training failed: {e}[/red]")
        return False
    except Exception as e:
        console.print(f"[red]Training failed: {e}[/red]")
        return False


def run_build_vector_index() -> bool:
    """Build vector index for semantic search."""
    try:
        from storage.threat_store import ThreatStore
        from vectorstore.indexer import ThreatIndexer

        records = ThreatStore().get_all()
        if not records:
            console.print("[yellow]  No records to index[/yellow]")
            return True

        indexer = ThreatIndexer()
        results = indexer.index_all(records)
        console.print(
            f"  Indexed {results['success']} records "
            f"(skipped: {results['skipped']}, failed: {results['failed']})"
        )
        return True
    except Exception as e:
        console.print(f"[red]Vector indexing failed: {e}[/red]")
        return False


def run_correlation() -> bool:
    """Run correlation engine."""
    try:
        from correlation.alert_manager import AlertManager
        from correlation.engine import CorrelationEngine
        from correlation.impact_analyzer import ImpactAnalyzer
        from storage.threat_store import ThreatStore

        records = ThreatStore().get_all()
        if not records:
            console.print("[yellow]  No records to correlate[/yellow]")
            return True

        engine = CorrelationEngine()
        groups = engine.correlate(records)

        if not groups:
            console.print("  No correlated groups found")
            return True

        analyzer = ImpactAnalyzer()
        assessments = analyzer.analyze_all(groups)

        manager = AlertManager()
        alerts = manager.create_alerts(assessments)

        if alerts:
            alert_path = manager.save_alerts(alerts)
            console.print(f"  Generated {len(alerts)} alerts from {len(groups)} groups")
            console.print(f"  Saved alerts to: {alert_path}")
        else:
            console.print(f"  Found {len(groups)} groups, no alerts above threshold")

        return True
    except Exception as e:
        console.print(f"[red]Correlation failed: {e}[/red]")
        return False


def run_generate_report() -> bool:
    """Generate executive report."""
    try:
        from datetime import datetime, UTC
        from llm.report_generator import ReportGenerator
        from storage.threat_store import ThreatStore

        records = ThreatStore().get_all()
        if not records:
            console.print("[yellow]  No records for report[/yellow]")
            return True

        generator = ReportGenerator()
        report = generator.generate_report(records)
        timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
        report_path = generator.save_report(report, f"platform_report_{timestamp}")
        console.print(f"  Generated report with {report.total_threats} threats")
        console.print(f"  Saved report to: {report_path}")
        return True
    except Exception as e:
        console.print(f"[red]Report generation failed: {e}[/red]")
        return False


def main() -> None:
    """Run the full platform pipeline."""
    setup_logging()

    console.print()
    console.print(
        Panel.fit(
            "[bold cyan]Security Intelligence Platform[/bold cyan]\n"
            "Running full pipeline...",
            border_style="cyan",
        )
    )
    console.print()

    steps = [
        ("Health Check", run_health_check),
        ("Ingest NVD CVEs", run_ingest_nvd),
        ("Ingest MITRE Techniques", run_ingest_mitre),
        ("Build Feature Dataset", run_build_dataset),
        ("Train ML Models", run_train_models),
        ("Build Vector Index", run_build_vector_index),
        ("Run Correlation", run_correlation),
        ("Generate Report", run_generate_report),
    ]

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
    ) as progress:
        overall_task = progress.add_task("Running platform...", total=len(steps))

        for step_name, step_fn in steps:
            progress.update(overall_task, description=f"[cyan]{step_name}[/cyan]")

            console.print(f"\n[bold blue]→ {step_name}[/bold blue]")

            success = step_fn()

            if not success:
                console.print(
                    f"\n[bold red]Pipeline stopped: {step_name} failed[/bold red]"
                )
                sys.exit(1)

            progress.advance(overall_task)

    console.print()
    console.print(
        Panel.fit(
            "[bold green]Pipeline completed successfully![/bold green]",
            border_style="green",
        )
    )
    console.print()


if __name__ == "__main__":
    main()
