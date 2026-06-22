"""Rich terminal dashboard utilities for threat intelligence output."""

from __future__ import annotations

from collections import Counter
from datetime import datetime

from rich.console import Console
from rich.table import Table

from config.settings import get_settings
from correlation.alert_manager import Alert
from correlation.engine import CorrelatedGroup
from mapping.normalizer import ThreatRecord


class ThreatDashboard:
    """Render threat intelligence views in rich terminal tables."""

    def __init__(self, console: Console | None = None) -> None:
        self._settings = get_settings()
        self._console = console or Console()
        self._alert_colors = {
            "critical": self._settings.CLI_ALERT_COLOR_CRITICAL,
            "high": self._settings.CLI_ALERT_COLOR_HIGH,
            "medium": self._settings.CLI_ALERT_COLOR_MEDIUM,
            "low": self._settings.CLI_ALERT_COLOR_LOW,
        }

    def render_summary(
        self,
        records: list[ThreatRecord] | None = None,
        alerts: list[Alert] | None = None,
        last_ingestion_timestamp: str | None = None,
    ) -> None:
        """Render high-level summary table."""
        safe_records = self._safe_records(records)
        safe_alerts = self._safe_alerts(alerts)
        if not safe_records and not safe_alerts:
            self._console.print("No threat data available to summarize.")
            return

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        mitre_counter: Counter[str] = Counter()
        for rec in safe_records:
            level = self._severity_level(rec.severity_score)
            severity_counts[level] += 1
            for tech_id in rec.mitre_technique_ids:
                if tech_id:
                    mitre_counter[tech_id] += 1

        top_mitre = ", ".join([item for item, _ in mitre_counter.most_common(5)]) or "-"
        table = Table(title="Threat Summary")
        table.add_column("Metric")
        table.add_column("Value")
        table.add_row("Total Threats", str(len(safe_records)))
        table.add_row("Critical", str(severity_counts["critical"]))
        table.add_row("High", str(severity_counts["high"]))
        table.add_row("Medium", str(severity_counts["medium"]))
        table.add_row("Low", str(severity_counts["low"]))
        table.add_row("Top 5 MITRE Techniques", top_mitre)
        table.add_row("Active Alerts", str(len(safe_alerts)))
        table.add_row("Last Ingestion Timestamp", self._safe_timestamp(last_ingestion_timestamp))
        self._console.print(table)

    def render_threats(self, records: list[ThreatRecord]) -> None:
        """Render threat records table."""
        safe_records = self._safe_records(records)
        if not safe_records:
            self._console.print("No threat records available.")
            return

        table = Table(title="Threat Records")
        table.add_column("ID")
        table.add_column("Source")
        table.add_column("Title")
        table.add_column("Severity")
        table.add_column("MITRE IDs")

        for rec in safe_records[: self._settings.MAX_TABLE_ROWS]:
            table.add_row(
                rec.record_id or "-",
                rec.source or "-",
                rec.title or "-",
                self._format_severity(rec.severity_score),
                ", ".join(rec.mitre_technique_ids) if rec.mitre_technique_ids else "-",
            )
        self._console.print(table)

    def render_alerts(self, alerts: list[Alert]) -> None:
        """Render alerts table with severity color coding."""
        safe_alerts = self._safe_alerts(alerts)
        if not safe_alerts:
            self._console.print("No active alerts.")
            return

        table = Table(title="Active Alerts")
        table.add_column("Alert ID")
        table.add_column("Title")
        table.add_column("Severity")
        table.add_column("Impact")
        table.add_column("Priority")
        table.add_column("Status")

        for alert in safe_alerts[: self._settings.MAX_TABLE_ROWS]:
            severity = (alert.severity or "low").lower()
            color = self._alert_colors.get(severity, self._settings.CLI_ALERT_COLOR_LOW)
            table.add_row(
                alert.alert_id,
                alert.title,
                f"[{color}]{severity}[/{color}]",
                f"{float(alert.impact_score):.2f}",
                str(alert.recommended_priority),
                alert.status,
            )
        self._console.print(table)

    def render_correlation_groups(self, groups: list[CorrelatedGroup]) -> None:
        """Render correlated groups table."""
        safe_groups = [group for group in groups if isinstance(group, CorrelatedGroup)]
        if not safe_groups:
            self._console.print("No correlation groups found.")
            return

        table = Table(title="Correlation Groups")
        table.add_column("Group ID")
        table.add_column("Size")
        table.add_column("Score")
        table.add_column("Primary Technique")
        table.add_column("Summary")

        for group in safe_groups[: self._settings.MAX_TABLE_ROWS]:
            table.add_row(
                group.group_id,
                str(len(group.records)),
                f"{float(group.correlation_score):.2f}",
                group.primary_technique or "unknown",
                group.group_summary or "-",
            )
        self._console.print(table)

    @staticmethod
    def _safe_records(records: list[ThreatRecord] | None) -> list[ThreatRecord]:
        if not isinstance(records, list):
            return []
        return [record for record in records if isinstance(record, ThreatRecord)]

    @staticmethod
    def _safe_alerts(alerts: list[Alert] | None) -> list[Alert]:
        if not isinstance(alerts, list):
            return []
        return [alert for alert in alerts if isinstance(alert, Alert)]

    def _severity_level(self, score: float | None) -> str:
        value = float(score or 0.0)
        if value >= self._settings.CLI_SEVERITY_CRITICAL_MIN:
            return "critical"
        if value >= self._settings.CLI_SEVERITY_HIGH_MIN:
            return "high"
        if value >= self._settings.CLI_SEVERITY_MEDIUM_MIN:
            return "medium"
        return "low"

    @staticmethod
    def _format_severity(score: float | None) -> str:
        if score is None:
            return "-"
        return f"{float(score):.2f}"

    @staticmethod
    def _safe_timestamp(value: str | None) -> str:
        if not value:
            return "-"
        try:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
            return value
        except ValueError:
            return "-"

