"""Standalone correlation pipeline runner.

Run:
    python -m correlation.run_correlation
"""

from __future__ import annotations

from correlation.alert_manager import AlertManager
from correlation.engine import CorrelationEngine
from correlation.impact_analyzer import ImpactAnalyzer
from storage.threat_store import ThreatStore


def run() -> None:
    """Execute end-to-end correlation, impact analysis, and alert generation."""
    store = ThreatStore()
    records = store.get_all()

    engine = CorrelationEngine()
    groups = engine.correlate(records)

    analyzer = ImpactAnalyzer()
    assessments = analyzer.analyze_all(groups)

    alert_manager = AlertManager()
    alerts = alert_manager.create_alerts(assessments)
    output_file = alert_manager.save_alerts(alerts)

    highest_score = max((assessment.impact_score for assessment in assessments), default=0.0)
    print(f"Groups found: {len(groups)}")
    print(f"Alerts created: {len(alerts)}")
    print(f"Highest impact score: {highest_score:.2f}")
    print(f"Alerts saved to: {output_file}")


if __name__ == "__main__":
    run()

