"""
Feed normalizer — factory functions for OTX and AbuseIPDB data.

Converts raw feed dicts into ``ThreatRecord`` objects using safe defaults
for every field so that incomplete upstream data never causes exceptions.
"""

from __future__ import annotations

from typing import Any

from mapping.normalizer import ThreatRecord


# ---------------------------------------------------------------------------
# OTX pulse → ThreatRecord
# ---------------------------------------------------------------------------

def otx_to_threat_record(pulse: dict[str, Any]) -> ThreatRecord:
    """Build a ``ThreatRecord`` from a normalised OTX pulse dict.

    Severity is derived from indicator count on a 0-10 scale:
    ``min(indicator_count, 100) / 10``.
    """
    if not isinstance(pulse, dict):
        return ThreatRecord(source="OTX")

    indicators = pulse.get("indicators", [])
    if not isinstance(indicators, list):
        indicators = []
    indicator_count = len(indicators)

    # Scale: 0-100 indicators → 0.0-10.0 severity
    severity = round(min(indicator_count, 100) / 10.0, 1)

    tags_raw = pulse.get("tags", [])
    if not isinstance(tags_raw, list):
        tags_raw = []
    tags = [str(t) for t in tags_raw if t]

    return ThreatRecord(
        source="OTX",
        record_id=str(pulse.get("id", "") or ""),
        title=str(pulse.get("name", "") or ""),
        description=str(pulse.get("description", "") or ""),
        severity_score=severity,
        published_date=str(pulse.get("created", "") or "") or None,
        tags=tags,
    )


# ---------------------------------------------------------------------------
# AbuseIPDB entry → ThreatRecord
# ---------------------------------------------------------------------------

def abuseipdb_to_threat_record(report: dict[str, Any]) -> ThreatRecord:
    """Build a ``ThreatRecord`` from a normalised AbuseIPDB entry/report.

    Severity maps ``abuseConfidenceScore`` (0-100) to a 0-10 scale:
    ``score / 10``.
    """
    if not isinstance(report, dict):
        return ThreatRecord(source="AbuseIPDB")

    confidence = report.get("abuseConfidenceScore", 0)
    try:
        confidence = float(confidence)
    except (ValueError, TypeError):
        confidence = 0.0
    confidence = max(0.0, min(confidence, 100.0))

    severity = round(confidence / 10.0, 1)

    ip_addr = str(report.get("ipAddress", "") or "")
    country = str(report.get("countryCode", "") or "")
    tags = [t for t in [ip_addr, country] if t]

    last_reported = str(report.get("lastReportedAt", "") or "")

    return ThreatRecord(
        source="AbuseIPDB",
        record_id=ip_addr,
        title=f"Abuse report: {ip_addr}" if ip_addr else "",
        description=f"AbuseIPDB confidence {confidence}%, country {country}",
        severity_score=severity,
        published_date=last_reported or None,
        tags=tags,
    )
