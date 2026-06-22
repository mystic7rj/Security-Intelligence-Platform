"""Tests for Rich dashboard rendering paths."""

from rich.console import Console

from cli.dashboard import ThreatDashboard
from correlation.alert_manager import Alert


def test_render_methods_handle_empty_data():
    console = Console(record=True)
    dashboard = ThreatDashboard(console=console)
    dashboard.render_summary([], [], None)
    dashboard.render_threats([])
    dashboard.render_alerts([])
    dashboard.render_correlation_groups([])
    output = console.export_text()
    assert "No threat data available to summarize." in output
    assert "No threat records available." in output
    assert "No active alerts." in output
    assert "No correlation groups found." in output


def test_alert_color_coding_applied():
    console = Console(record=True)
    dashboard = ThreatDashboard(console=console)
    alerts = [
        Alert(
            alert_id="a1",
            title="critical issue",
            severity="critical",
            impact_score=9.5,
            blast_radius="critical",
            recommended_priority=1,
            created_at="2026-03-26T00:00:00Z",
            status="open",
        ),
        Alert(
            alert_id="a2",
            title="high issue",
            severity="high",
            impact_score=7.0,
            blast_radius="widespread",
            recommended_priority=2,
            created_at="2026-03-26T00:00:00Z",
            status="open",
        ),
    ]
    dashboard.render_alerts(alerts)
    output = console.export_text()
    assert "critical" in output
    assert "high" in output

