"""Unit tests for regex-based text feature extraction."""

from features.text_features import extract_text_features


def test_detects_cve_reference():
    features = extract_text_features("Issue tracked as CVE-2026-12345 in advisory.")
    assert features["has_cve_reference"] == 1


def test_detects_ip_address():
    features = extract_text_features("Observed callback to 203.0.113.7 during analysis.")
    assert features["has_ip_address"] == 1


def test_detects_url():
    features = extract_text_features("Details at https://example.com/report for analysts.")
    assert features["has_url"] == 1

