"""Main feature extraction entrypoint for ThreatRecord objects."""

from __future__ import annotations

from mapping.normalizer import ThreatRecord

from features.severity_features import extract_severity_features
from features.text_features import extract_text_features


def _coerce_numeric(value: object) -> int | float:
    """Convert values to numeric features with safe defaults."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return int(value)
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0


def extract_features(record: ThreatRecord) -> dict[str, int | float]:
    """Return a flat numeric feature dictionary for a ThreatRecord."""
    if not isinstance(record, ThreatRecord):
        return {
            "word_count": 0,
            "unique_word_count": 0,
            "avg_word_length": 0.0,
            "has_cve_reference": 0,
            "has_ip_address": 0,
            "has_url": 0,
            "description_length": 0,
            "keyword_density": 0.0,
            "severity_score": 0.0,
            "has_severity": 0,
            "mitre_technique_count": 0,
            "has_mitre_mapping": 0,
            "tag_count": 0,
            "source_encoded": 0,
            "is_recent": 0,
        }

    description = getattr(record, "description", "")
    text_features = extract_text_features(
        description if isinstance(description, str) else ""
    )
    severity_features = extract_severity_features(record)

    combined: dict[str, float] = {}
    combined.update(text_features)
    combined.update(severity_features)

    return {key: _coerce_numeric(value) for key, value in combined.items()}

