"""CLI commands for threat searching."""

from __future__ import annotations

import click
from rich.console import Console

from cli.dashboard import ThreatDashboard
from config.settings import get_settings
from retrieval.threat_retriever import ThreatRetriever
from storage.threat_store import ThreatStore


@click.group()
@click.pass_context
def search(ctx: click.Context) -> None:
    """Search threats by semantic query or metadata."""
    _ = ctx


@search.command("semantic")
@click.option("--query", required=True, type=str)
def search_semantic(query: str) -> None:
    """Run semantic retrieval and render results."""
    console = Console()
    dashboard = ThreatDashboard(console=console)
    try:
        results = ThreatRetriever().search(query)
        dashboard.render_threats(results)
    except Exception as exc:
        console.print(f"Semantic search unavailable: {exc}")


@search.command("by-id")
@click.option("--record-id", required=True, type=str)
def search_by_id(record_id: str) -> None:
    """Fetch single record by id and render."""
    console = Console()
    dashboard = ThreatDashboard(console=console)
    try:
        record = ThreatStore().get_by_id(record_id)
        if record is None:
            console.print(f"Record not found: {record_id}")
            return
        dashboard.render_threats([record])
    except Exception as exc:
        console.print(f"Lookup failed: {exc}")


@search.command("by-severity")
@click.option("--level", required=True, type=click.Choice(["low", "medium", "high", "critical"]))
def search_by_severity(level: str) -> None:
    """Filter threat store by severity level."""
    console = Console()
    dashboard = ThreatDashboard(console=console)
    settings = get_settings()

    def _bounds(selected: str) -> tuple[float, float]:
        if selected == "critical":
            return (settings.CLI_SEVERITY_CRITICAL_MIN, 10.0)
        if selected == "high":
            return (settings.CLI_SEVERITY_HIGH_MIN, settings.CLI_SEVERITY_CRITICAL_MIN - 0.01)
        if selected == "medium":
            return (settings.CLI_SEVERITY_MEDIUM_MIN, settings.CLI_SEVERITY_HIGH_MIN - 0.01)
        return (settings.CLI_SEVERITY_LOW_MIN, settings.CLI_SEVERITY_MEDIUM_MIN - 0.01)

    try:
        lower, upper = _bounds(level)
        results = ThreatStore().filter_by_severity(min_score=lower, max_score=upper)
        dashboard.render_threats(results)
    except Exception as exc:
        console.print(f"Severity search failed: {exc}")

