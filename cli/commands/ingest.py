"""CLI commands for threat data ingestion."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

import click
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

from config.settings import get_settings
from etl.abuseipdb_pipeline import AbuseIPDBPipeline
from etl.cve_pipeline import CVEPipeline
from etl.mitre_pipeline import MitrePipeline
from etl.otx_pipeline import OTXPipeline
from ingestion.abuseipdb_client import AbuseIPDBClient
from ingestion.mitre_client import MitreClient
from ingestion.nvd_client import NVDClient
from ingestion.otx_client import OTXClient
from storage.local_store import LocalStore
from storage.threat_store import ThreatStore

logger = logging.getLogger(__name__)


@click.group()
@click.pass_context
def ingest(ctx: click.Context) -> None:
    """Run ingestion pipelines."""
    _ = ctx


def _run_with_progress(label: str, runner) -> tuple[bool, str]:
    console = Console()
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console) as progress:
        progress.add_task(description=label, total=None)
        try:
            runner()
            return True, f"{label} completed"
        except Exception as exc:
            logger.exception("%s failed", label)
            return False, f"{label} failed: {exc}"


@ingest.command("nvd")
def ingest_nvd() -> None:
    """Run CVE/NVD pipeline."""
    settings = get_settings()

    def _runner() -> None:
        client = NVDClient(api_key=settings.NVD_API_KEY, timeout=settings.REQUEST_TIMEOUT)
        try:
            end_date = datetime.now(UTC)
            start_date = end_date - timedelta(days=7)
            store = LocalStore(settings.DATA_DIR)
            threat_store = ThreatStore()
            mapper = MitreClient()
            pipeline = CVEPipeline(
                nvd_client=client,
                store=store,
                start_date=start_date,
                end_date=end_date,
                threat_store=threat_store,
                mitre_techniques=mapper.get_all_techniques(),
            )
            pipeline.run()
        finally:
            client.close()

    success, message = _run_with_progress("Running NVD pipeline", _runner)
    click.echo(f"{'SUCCESS' if success else 'FAILED'}: {message}")


@ingest.command("mitre")
def ingest_mitre() -> None:
    """Run MITRE pipeline."""
    def _runner() -> None:
        pipeline = MitrePipeline(mitre_client=MitreClient(), threat_store=ThreatStore())
        pipeline.run()

    success, message = _run_with_progress("Running MITRE pipeline", _runner)
    click.echo(f"{'SUCCESS' if success else 'FAILED'}: {message}")


@ingest.command("all")
def ingest_all() -> None:
    """Run all ingestion pipelines sequentially."""
    settings = get_settings()

    results: list[tuple[str, bool, str]] = []

    def _nvd() -> None:
        client = NVDClient(api_key=settings.NVD_API_KEY, timeout=settings.REQUEST_TIMEOUT)
        try:
            end_date = datetime.now(UTC)
            start_date = end_date - timedelta(days=7)
            pipeline = CVEPipeline(
                nvd_client=client,
                store=LocalStore(settings.DATA_DIR),
                start_date=start_date,
                end_date=end_date,
                threat_store=ThreatStore(),
                mitre_techniques=MitreClient().get_all_techniques(),
            )
            pipeline.run()
        finally:
            client.close()

    def _mitre() -> None:
        MitrePipeline(mitre_client=MitreClient(), threat_store=ThreatStore()).run()

    def _otx() -> None:
        if not settings.OTX_API_KEY:
            raise RuntimeError("OTX_API_KEY not configured")
        client = OTXClient(
            api_key=settings.OTX_API_KEY,
            base_url=settings.OTX_BASE_URL,
            timeout=settings.REQUEST_TIMEOUT,
        )
        try:
            OTXPipeline(otx_client=client, threat_store=ThreatStore()).run()
        finally:
            client.close()

    def _abuse() -> None:
        if not settings.ABUSEIPDB_API_KEY:
            raise RuntimeError("ABUSEIPDB_API_KEY not configured")
        client = AbuseIPDBClient(
            api_key=settings.ABUSEIPDB_API_KEY,
            base_url=settings.ABUSEIPDB_BASE_URL,
            timeout=settings.REQUEST_TIMEOUT,
        )
        try:
            AbuseIPDBPipeline(abuseipdb_client=client, threat_store=ThreatStore()).run()
        finally:
            client.close()

    for label, runner in [
        ("NVD", _nvd),
        ("MITRE", _mitre),
        ("OTX", _otx),
        ("AbuseIPDB", _abuse),
    ]:
        ok, msg = _run_with_progress(f"Running {label} pipeline", runner)
        results.append((label, ok, msg))

    for label, ok, msg in results:
        click.echo(f"{label}: {'SUCCESS' if ok else 'FAILED'} - {msg}")

