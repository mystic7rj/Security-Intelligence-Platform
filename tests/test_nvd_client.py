"""Tests for the NVD client — response parsing with mocked HTTP."""

from datetime import datetime
from unittest.mock import MagicMock, patch

import pytest

from ingestion.nvd_client import NVDClient
from ingestion.rate_limiter import RateLimiter


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

SAMPLE_NVD_RESPONSE = {
    "resultsPerPage": 1,
    "startIndex": 0,
    "totalResults": 1,
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2023-12345",
                "published": "2023-06-15T17:15:09.300",
                "descriptions": [
                    {"lang": "en", "value": "A sample vulnerability description."},
                    {"lang": "es", "value": "Descripción de ejemplo."},
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "version": "3.1",
                                "baseScore": 7.5,
                                "baseSeverity": "HIGH",
                            }
                        }
                    ]
                },
                "references": [
                    {"url": "https://example.com/advisory/1", "source": "nvd"},
                    {"url": "https://example.com/advisory/2", "source": "nvd"},
                ],
            }
        }
    ],
}

SAMPLE_NVD_EMPTY = {
    "resultsPerPage": 0,
    "startIndex": 0,
    "totalResults": 0,
    "vulnerabilities": [],
}


@pytest.fixture
def fast_limiter():
    return RateLimiter(rate=100.0, capacity=100)


@pytest.fixture
def client(fast_limiter):
    return NVDClient(api_key="test-key", rate_limiter=fast_limiter, timeout=5)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestNormalize:
    def test_extracts_all_fields(self):
        item = SAMPLE_NVD_RESPONSE["vulnerabilities"][0]
        result = NVDClient._normalize(item)

        assert result["id"] == "CVE-2023-12345"
        assert result["description"] == "A sample vulnerability description."
        assert result["cvss_score"] == 7.5
        assert result["published_date"] == "2023-06-15T17:15:09.300"
        assert len(result["references"]) == 2
        assert "https://example.com/advisory/1" in result["references"]

    def test_handles_missing_metrics(self):
        item = {"cve": {"id": "CVE-2023-99999", "descriptions": [], "metrics": {}}}
        result = NVDClient._normalize(item)
        assert result["cvss_score"] is None

    def test_handles_missing_descriptions(self):
        item = {"cve": {"id": "CVE-2023-00001"}}
        result = NVDClient._normalize(item)
        assert result["description"] == ""

    def test_falls_back_to_first_description(self):
        item = {
            "cve": {
                "id": "CVE-2023-00002",
                "descriptions": [{"lang": "fr", "value": "Vulnérabilité"}],
            }
        }
        result = NVDClient._normalize(item)
        assert result["description"] == "Vulnérabilité"

    def test_handles_empty_item(self):
        result = NVDClient._normalize({})
        assert result["id"] == "UNKNOWN"


class TestFetchCves:
    @patch.object(NVDClient, "get")
    def test_returns_normalized_list(self, mock_get, client):
        mock_get.return_value = SAMPLE_NVD_RESPONSE
        start = datetime(2023, 6, 1)
        end = datetime(2023, 6, 30)

        results = client.fetch_cves(start, end)

        assert len(results) == 1
        assert results[0]["id"] == "CVE-2023-12345"
        mock_get.assert_called_once()

    @patch.object(NVDClient, "get")
    def test_empty_response(self, mock_get, client):
        mock_get.return_value = SAMPLE_NVD_EMPTY
        start = datetime(2023, 1, 1)
        end = datetime(2023, 1, 2)

        results = client.fetch_cves(start, end)
        assert results == []

    @patch.object(NVDClient, "get")
    def test_caps_results_per_page(self, mock_get, client):
        mock_get.return_value = SAMPLE_NVD_EMPTY
        start = datetime(2023, 1, 1)
        end = datetime(2023, 1, 2)

        client.fetch_cves(start, end, results_per_page=5000)
        call_params = mock_get.call_args[1].get("params") or mock_get.call_args[0][1]
        # The client should cap resultsPerPage to 2000
        if isinstance(call_params, dict):
            assert call_params["resultsPerPage"] <= 2000
