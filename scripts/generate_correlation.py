"""Batch correlation job: produce persisted alerts + correlation-group artifacts.

Correlation is O(N^2) over the record set (the keyword-overlap rule tokenizes
every description pair), so it is far too slow to run inside a request. Instead
this script runs it once offline and writes two artifacts the API serves:

  * ``data/alerts/alerts_*.json``        - operational alerts (via AlertManager)
  * ``data/alerts/correlation_groups.json`` - slim group + impact summary

Usage::

    python -m scripts.generate_correlation --limit 1000

``--limit`` caps how many records are correlated (newest-first by published
date) to keep runtime bounded; pass 0 to correlate everything (very slow).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from config.settings import get_settings
from correlation.alert_manager import AlertManager
from correlation.engine import CorrelationEngine
from correlation.impact_analyzer import ImpactAnalyzer
from storage.threat_store import ThreatStore

CORRELATION_GROUPS_FILENAME = "correlation_groups.json"


def _alert_dir() -> Path:
    settings = get_settings()
    alert_dir = Path(settings.ALERT_OUTPUT_DIR)
    if not alert_dir.is_absolute():
        alert_dir = Path(__file__).resolve().parent.parent / alert_dir
    alert_dir.mkdir(parents=True, exist_ok=True)
    return alert_dir


def generate(limit: int = 1000) -> dict:
    """Run correlation + impact analysis and persist both artifacts."""
    records = ThreatStore().get_all()
    # Newest first so a cap keeps the most recent, most relevant records.
    records.sort(key=lambda r: r.published_date or "", reverse=True)
    if limit and limit > 0:
        records = records[:limit]

    print(f"Correlating {len(records)} records...", flush=True)
    groups = CorrelationEngine().correlate(records)
    print(f"Found {len(groups)} correlated groups", flush=True)

    assessments = ImpactAnalyzer().analyze_all(groups)
    impact_by_group = {a.group_id: a for a in assessments}

    manager = AlertManager()
    alerts = manager.create_alerts(assessments)
    alerts_path = manager.save_alerts(alerts)
    print(f"Saved {len(alerts)} alerts -> {alerts_path}", flush=True)

    # Slim, JSON-friendly group summaries (full records would be huge).
    group_payload = []
    for group in groups:
        impact = impact_by_group.get(group.group_id)
        group_payload.append(
            {
                "group_id": group.group_id,
                "size": len(group.records),
                "correlation_score": round(float(group.correlation_score), 3),
                "primary_technique": group.primary_technique or "unknown",
                "group_summary": group.group_summary or "",
                "created_at": group.created_at,
                "record_ids": [r.record_id for r in group.records][:25],
                "impact_score": round(float(impact.impact_score), 2) if impact else 0.0,
                "impact_level": impact.impact_level if impact else "low",
                "blast_radius": impact.blast_radius if impact else "isolated",
                "recommended_priority": impact.recommended_priority if impact else 5,
            }
        )

    groups_path = _alert_dir() / CORRELATION_GROUPS_FILENAME
    groups_path.write_text(
        json.dumps(group_payload, indent=2, default=str), encoding="utf-8"
    )
    print(f"Saved {len(group_payload)} group summaries -> {groups_path}", flush=True)

    return {"groups": len(group_payload), "alerts": len(alerts)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate correlation artifacts.")
    parser.add_argument(
        "--limit",
        type=int,
        default=1000,
        help="Max records to correlate (0 = all; very slow).",
    )
    args = parser.parse_args()
    generate(limit=args.limit)


if __name__ == "__main__":
    main()
