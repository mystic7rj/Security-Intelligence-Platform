"""Pure text feature extraction helpers (regex-only)."""

from __future__ import annotations

import re

from config.settings import get_settings

_WORD_PATTERN = re.compile(r"\b[a-zA-Z0-9]+\b")
_CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_IPV4_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_URL_PATTERN = re.compile(r"\b(?:https?://|www\.)\S+\b", re.IGNORECASE)


def _safe_text(text: str | None) -> str:
    """Return validated text input as a plain string."""
    if not isinstance(text, str):
        return ""
    return text.strip()


def extract_text_features(text: str) -> dict[str, int | float]:
    """Extract numeric features from free-text description."""
    safe_text = _safe_text(text)
    settings = get_settings()

    words = _WORD_PATTERN.findall(safe_text.lower())
    word_count = len(words)
    unique_word_count = len(set(words))
    avg_word_length = (
        sum(len(word) for word in words) / word_count if word_count > 0 else 0.0
    )
    description_length = len(safe_text)

    has_cve_reference = 1 if _CVE_PATTERN.search(safe_text) else 0
    has_ip_address = 1 if _IPV4_PATTERN.search(safe_text) else 0
    has_url = 1 if _URL_PATTERN.search(safe_text) else 0

    if description_length >= settings.MIN_DESCRIPTION_LENGTH and word_count > 0:
        keyword_density = unique_word_count / word_count
    else:
        keyword_density = 0.0

    return {
        "word_count": int(word_count),
        "unique_word_count": int(unique_word_count),
        "avg_word_length": float(avg_word_length),
        "has_cve_reference": int(has_cve_reference),
        "has_ip_address": int(has_ip_address),
        "has_url": int(has_url),
        "description_length": int(description_length),
        "keyword_density": float(keyword_density),
    }

