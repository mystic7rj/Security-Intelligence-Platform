"""
Pydantic v2 threat-record model and factory functions.

Provides a unified ``ThreatRecord`` schema so that data from different
sources (NVD CVEs, MITRE ATT&CK techniques) can be stored, queried, and
compared using a single shape.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field


class ThreatRecord(BaseModel):
    """Canonical threat-intelligence record.

    Every field has a safe default so construction never raises when
    optional upstream data is missing.
    """

    source: str = ""
    record_id: str = ""
    title: str = ""
    description: str = ""
    severity_score: float | None = None
    published_date: str | None = None
    tags: list[str] = Field(default_factory=list)
    mitre_technique_ids: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Factory helpers
# ---------------------------------------------------------------------------

def cve_to_threat_record(raw_cve: dict[str, Any]) -> ThreatRecord:
    """Build a ``ThreatRecord`` from a normalised CVE dict.

    Expected keys (all optional): id, description, cvss_score,
    published_date, references.
    """
    if not isinstance(raw_cve, dict):
        return ThreatRecord(source="NVD")

    tags: list[str] = []
    # Extract CWE IDs from references or description
    description = str(raw_cve.get("description", "") or "")
    cwe_ids = re.findall(r"CWE-\d+", description, re.IGNORECASE)
    tags.extend([cwe.upper() for cwe in cwe_ids])

    # Also look in references for CWE IDs
    for ref in raw_cve.get("references", []):
        ref_str = str(ref) if ref else ""
        cwe_in_ref = re.findall(r"CWE-\d+", ref_str, re.IGNORECASE)
        tags.extend([c.upper() for c in cwe_in_ref])

    # Deduplicate while preserving order
    seen: set[str] = set()
    unique_tags: list[str] = []
    for t in tags:
        if t not in seen:
            seen.add(t)
            unique_tags.append(t)

    score = raw_cve.get("cvss_score")
    if score is not None:
        try:
            score = float(score)
        except (ValueError, TypeError):
            score = None

    return ThreatRecord(
        source="NVD",
        record_id=str(raw_cve.get("id", "") or ""),
        title=str(raw_cve.get("id", "") or ""),
        description=description,
        severity_score=score,
        published_date=str(raw_cve.get("published_date", "") or "") or None,
        tags=unique_tags,
    )


def mitre_to_threat_record(raw_technique: dict[str, Any]) -> ThreatRecord:
    """Build a ``ThreatRecord`` from a flattened MITRE technique dict.

    Expected keys (all optional): id, name, description, tactic,
    platforms, detection.
    """
    if not isinstance(raw_technique, dict):
        return ThreatRecord(source="MITRE")

    tactics = raw_technique.get("tactic", [])
    if isinstance(tactics, str):
        tactics = [tactics] if tactics else []
    elif not isinstance(tactics, list):
        tactics = []

    platforms = raw_technique.get("platforms", [])
    if not isinstance(platforms, list):
        platforms = []

    tags = [str(t) for t in tactics] + [str(p) for p in platforms]

    tech_id = str(raw_technique.get("id", "") or "")

    return ThreatRecord(
        source="MITRE",
        record_id=tech_id,
        title=str(raw_technique.get("name", "") or ""),
        description=str(raw_technique.get("description", "") or ""),
        severity_score=None,
        published_date=None,
        tags=tags,
        mitre_technique_ids=[tech_id] if tech_id else [],
    )
