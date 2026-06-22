"""Severity/source/time-derived feature extraction for ThreatRecord."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from mapping.normalizer import ThreatRecord

SOURCE_ENCODING: dict[str, int] = {
    "NVD": 0,
    "OTX": 1,
    "MITRE": 2,
    "ABUSEIPDB": 3,
}
DEFAULT_SOURCE_ENCODING = 0
RECENT_DAYS = 90
MAX_SEVERITY = 10.0


def _safe_float(value: object) -> float:
    """Convert input to float, returning 0.0 for invalid values."""
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return 0.0
    return numeric


def _parse_iso_datetime(value: object) -> datetime | None:
    """Parse date-time safely (supports trailing 'Z')."""
    if not isinstance(value, str) or not value.strip():
        return None

    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = f"{candidate[:-1]}+00:00"

    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def extract_severity_features(record: ThreatRecord) -> dict[str, int | float]:
    """Extract numeric severity/context features from a ThreatRecord."""
    source_value = str(getattr(record, "source", "") or "").upper()
    source_encoded = SOURCE_ENCODING.get(source_value, DEFAULT_SOURCE_ENCODING)

    raw_score = getattr(record, "severity_score", None)
    score = _safe_float(raw_score) if raw_score is not None else 0.0
    score = max(0.0, min(score, MAX_SEVERITY))
    severity_score = score / MAX_SEVERITY
    has_severity = 1 if raw_score is not None else 0

    mitre_ids = getattr(record, "mitre_technique_ids", [])
    if not isinstance(mitre_ids, list):
        mitre_ids = []
    mitre_technique_count = len(mitre_ids)
    has_mitre_mapping = 1 if mitre_technique_count > 0 else 0

    tags = getattr(record, "tags", [])
    if not isinstance(tags, list):
        tags = []
    tag_count = len(tags)

    published = _parse_iso_datetime(getattr(record, "published_date", None))
    now_utc = datetime.now(UTC)
    cutoff = now_utc - timedelta(days=RECENT_DAYS)
    is_recent = 1 if (published is not None and published >= cutoff) else 0

    return {
        "severity_score": float(severity_score),
        "has_severity": int(has_severity),
        "mitre_technique_count": int(mitre_technique_count),
        "has_mitre_mapping": int(has_mitre_mapping),
        "tag_count": int(tag_count),
        "source_encoded": int(source_encoded),
        "is_recent": int(is_recent),
    }

