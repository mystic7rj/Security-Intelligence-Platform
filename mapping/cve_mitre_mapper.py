"""
CVE ↔ MITRE ATT&CK mapper.

Enriches a CVE-sourced ``ThreatRecord`` by finding matching ATT&CK
techniques via:
  1. CWE-ID overlap between CVE tags and technique metadata.
  2. Keyword overlap between CVE and technique descriptions.
"""

from __future__ import annotations

import re
import string
from collections import Counter

from mapping.normalizer import ThreatRecord

# Words too common to be meaningful in security descriptions
_STOP_WORDS: set[str] = {
    "a", "an", "the", "and", "or", "but", "in", "on", "at", "to", "for",
    "of", "with", "by", "from", "is", "it", "as", "be", "was", "are",
    "that", "this", "can", "may", "not", "has", "have", "had", "will",
    "been", "which", "when", "where", "who", "all", "if", "its", "do",
    "no", "so", "up", "out", "than", "into", "over", "such", "through",
    "about", "also", "any", "each", "other", "some", "them", "then",
    "there", "these", "they", "those", "what", "could", "would", "should",
    "does", "did", "their", "more", "use", "used", "using", "an", "via",
}

# Regex to strip punctuation (keep hyphens inside words like CWE-79)
_PUNCT_TABLE = str.maketrans("", "", string.punctuation.replace("-", ""))


def _tokenize(text: str) -> list[str]:
    """Lower-case, strip punctuation, split, remove stop-words."""
    text = text.lower().translate(_PUNCT_TABLE)
    return [w for w in text.split() if w and w not in _STOP_WORDS and len(w) > 2]


def _extract_cwe_ids(text: str) -> set[str]:
    """Find all CWE-<digits> identifiers in *text* (case-insensitive)."""
    return {m.upper() for m in re.findall(r"CWE-\d+", text, re.IGNORECASE)}


def _top_keywords(text: str, n: int = 10) -> set[str]:
    """Return the *n* most frequent meaningful tokens from *text*."""
    tokens = _tokenize(text)
    if not tokens:
        return set()
    return {word for word, _ in Counter(tokens).most_common(n)}


def map_cve_to_mitre(
    cve_record: ThreatRecord,
    techniques: list[dict],
) -> ThreatRecord:
    """Return an enriched copy of *cve_record* with matched technique IDs.

    Matching rules (case-insensitive, punctuation-stripped):
      a. **CWE match** — any CWE-ID present in both the CVE tags and the
         technique's description or metadata.
      b. **Keyword overlap** — ≥ 3 of the CVE description's top-10 keywords
         appear in the technique description.

    Args:
        cve_record: A ``ThreatRecord`` originating from a CVE.
        techniques: List of flattened MITRE technique dicts (as produced by
            ``MitreClient.get_all_techniques``).

    Returns:
        A new ``ThreatRecord`` with ``mitre_technique_ids`` populated.
    """
    matched_ids: list[str] = []

    # Pre-compute CVE-side data
    cve_cwes: set[str] = {t.upper() for t in cve_record.tags if re.match(r"CWE-\d+", t, re.IGNORECASE)}
    cve_keywords = _top_keywords(cve_record.description)

    for tech in techniques:
        if not isinstance(tech, dict):
            continue

        tech_id = str(tech.get("id", "") or "")
        if not tech_id:
            continue

        tech_desc = str(tech.get("description", "") or "")

        # Rule a: CWE overlap
        if cve_cwes:
            tech_cwes = _extract_cwe_ids(tech_desc)
            if cve_cwes & tech_cwes:
                matched_ids.append(tech_id)
                continue

        # Rule b: Keyword overlap (threshold: 3 common keywords)
        if cve_keywords:
            tech_keywords = _top_keywords(tech_desc)
            overlap = cve_keywords & tech_keywords
            if len(overlap) >= 3:
                matched_ids.append(tech_id)

    # Deduplicate while preserving order
    seen: set[str] = set()
    unique: list[str] = []
    for mid in matched_ids:
        if mid not in seen:
            seen.add(mid)
            unique.append(mid)

    return cve_record.model_copy(update={"mitre_technique_ids": unique})
