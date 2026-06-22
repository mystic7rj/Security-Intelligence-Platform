"""CLI commands for report generation and viewing."""

from __future__ import annotations

import json
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from config.settings import get_settings
from llm.report_generator import ReportGenerator
from storage.threat_store import ThreatStore


@click.group()
@click.pass_context
def report(ctx: click.Context) -> None:
    """Generate and manage reports."""
    _ = ctx


@report.command("generate")
def report_generate() -> None:
    """Generate report from all threat records."""
    console = Console()
    try:
        records = ThreatStore().get_all()
        generator = ReportGenerator()
        generated = generator.generate_report(records)
        path = generator.save_report(generated, "threat_report")
        console.print(f"Report saved: {path}")
    except Exception as exc:
        console.print(f"Report generation failed: {exc}")


@report.command("show")
@click.option("--filename", required=True, type=str)
def report_show(filename: str) -> None:
    """Render saved report content in terminal."""
    console = Console()
    settings = get_settings()
    try:
        report_dir = Path(settings.REPORT_OUTPUT_DIR)
        if not report_dir.is_absolute():
            report_dir = Path(__file__).resolve().parent.parent.parent / report_dir
        report_path = report_dir / filename
        if not report_path.exists():
            console.print(f"Report not found: {filename}")
            return
        with open(report_path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        if not isinstance(payload, dict):
            console.print("Invalid report format.")
            return

        table = Table(title=f"Report: {filename}")
        table.add_column("Field")
        table.add_column("Value")
        for key in [
            "title",
            "generated_at",
            "executive_summary",
            "total_threats",
            "critical_count",
            "high_count",
            "medium_count",
            "low_count",
        ]:
            table.add_row(key, str(payload.get(key, "-")))
        console.print(table)
    except Exception as exc:
        console.print(f"Failed to show report: {exc}")


@report.command("list")
def report_list() -> None:
    """List available saved reports."""
    console = Console()
    settings = get_settings()
    try:
        report_dir = Path(settings.REPORT_OUTPUT_DIR)
        if not report_dir.is_absolute():
            report_dir = Path(__file__).resolve().parent.parent.parent / report_dir
        report_dir.mkdir(parents=True, exist_ok=True)
        reports = sorted([item.name for item in report_dir.glob("*.json")])
        if not reports:
            console.print("No reports found.")
            return
        table = Table(title="Saved Reports")
        table.add_column("Filename")
        for name in reports:
            table.add_row(name)
        console.print(table)
    except Exception as exc:
        console.print(f"Failed to list reports: {exc}")

