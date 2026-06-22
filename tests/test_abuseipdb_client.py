"""Tests for AbuseIPDBClient — IP validation, blacklist parsing, errors."""

from unittest.mock import patch

import pytest

from ingestion.abuseipdb_client import AbuseIPDBClient, _validate_ip
from ingestion.base_client import APIClientError
from ingestion.rate_limiter import RateLimiter


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

SAMPLE_BLACKLIST_RESPONSE = {
    "data": [
        {"ipAddress": "1.2.3.4", "abuseConfidenceScore": 100, "countryCode": "CN"},
        {"ipAddress": "5.6.7.8", "abuseConfidenceScore": 95, "countryCode": "RU"},
    ]
}

SAMPLE_CHECK_RESPONSE = {
    "data": {
        "ipAddress": "1.2.3.4",
        "abuseConfidenceScore": 100,
        "countryCode": "CN",
        "isp": "Bad ISP",
        "domain": "evil.cn",
        "totalReports": 42,
        "lastReportedAt": "2026-03-01T00:00:00+00:00",
    }
}


@pytest.fixture
def fast_limiter():
    return RateLimiter(rate=100.0, capacity=100)


@pytest.fixture
def client(fast_limiter):
    return AbuseIPDBClient(api_key="test-key", rate_limiter=fast_limiter, timeout=5)


# ---------------------------------------------------------------------------
# IP validation
# ---------------------------------------------------------------------------


class TestIPValidation:
    def test_valid_ipv4(self):
        assert _validate_ip("192.168.1.1") == "192.168.1.1"

    def test_valid_ipv6(self):
        assert _validate_ip("::1") == "::1"

    def test_strips_whitespace(self):
        assert _validate_ip("  10.0.0.1  ") == "10.0.0.1"

    def test_rejects_garbage(self):
        with pytest.raises(ValueError, match="Invalid IP"):
            _validate_ip("not-an-ip")

    def test_rejects_empty(self):
        with pytest.raises(ValueError, match="Invalid IP"):
            _validate_ip("")

    def test_rejects_hostname(self):
        with pytest.raises(ValueError, match="Invalid IP"):
            _validate_ip("example.com")

    def test_check_ip_rejects_bad_format(self, client):
        with pytest.raises(ValueError, match="Invalid IP"):
            client.check_ip("bad-ip")


# ---------------------------------------------------------------------------
# Blacklist parsing
# ---------------------------------------------------------------------------


class TestGetBlacklist:
    @patch.object(AbuseIPDBClient, "get")
    def test_returns_normalised_entries(self, mock_get, client):
        mock_get.return_value = SAMPLE_BLACKLIST_RESPONSE
        entries = client.get_blacklist(confidence_minimum=90, limit=100)

        assert len(entries) == 2
        assert entries[0]["ipAddress"] == "1.2.3.4"
        assert entries[0]["abuseConfidenceScore"] == 100
        assert entries[1]["countryCode"] == "RU"

    @patch.object(AbuseIPDBClient, "get")
    def test_empty_response(self, mock_get, client):
        mock_get.return_value = {"data": []}
        assert client.get_blacklist() == []

    @patch.object(AbuseIPDBClient, "get")
    def test_non_list_data(self, mock_get, client):
        mock_get.return_value = {"data": "bad"}
        assert client.get_blacklist() == []

    @patch.object(AbuseIPDBClient, "get")
    def test_clamps_confidence_range(self, mock_get, client):
        mock_get.return_value = {"data": []}
        client.get_blacklist(confidence_minimum=200, limit=0)
        call_params = mock_get.call_args[1].get("params") or mock_get.call_args[0][1]
        if isinstance(call_params, dict):
            assert call_params["confidenceMinimum"] <= 100
            assert call_params["limit"] >= 1


class TestCheckIP:
    @patch.object(AbuseIPDBClient, "get")
    def test_returns_normalised_report(self, mock_get, client):
        mock_get.return_value = SAMPLE_CHECK_RESPONSE
        report = client.check_ip("1.2.3.4")

        assert report["ipAddress"] == "1.2.3.4"
        assert report["abuseConfidenceScore"] == 100
        assert report["totalReports"] == 42
        assert report["isp"] == "Bad ISP"


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------


class TestErrorHandling:
    @patch.object(AbuseIPDBClient, "_request")
    def test_402_raises_clear_message(self, mock_request, client):
        mock_request.side_effect = APIClientError(
            "402 Payment Required", status_code=402
        )
        with pytest.raises(APIClientError, match="quota exceeded"):
            client.get("blacklist")
