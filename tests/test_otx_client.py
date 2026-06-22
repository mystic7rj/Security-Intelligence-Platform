"""Tests for OTXClient — response parsing, pagination, error handling."""

from unittest.mock import patch, MagicMock

import pytest

from ingestion.otx_client import OTXClient
from ingestion.base_client import APIClientError
from ingestion.rate_limiter import RateLimiter


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

SAMPLE_PULSE = {
    "id": "abc123",
    "name": "Malware Campaign X",
    "description": "Tracks indicators for campaign X.",
    "tags": ["malware", "apt"],
    "indicators": [
        {"id": "1", "indicator": "1.2.3.4", "type": "IPv4"},
        {"id": "2", "indicator": "evil.com", "type": "domain"},
    ],
    "created": "2026-01-10T00:00:00",
    "modified": "2026-01-12T00:00:00",
}

SAMPLE_SUBSCRIBED_RESPONSE = {
    "results": [SAMPLE_PULSE],
    "count": 1,
    "next": None,
}

SAMPLE_INDICATORS_RESPONSE = {
    "results": [
        {"id": "1", "indicator": "1.2.3.4", "type": "IPv4", "description": "C2 IP"},
        {"id": "2", "indicator": "evil.com", "type": "domain", "description": ""},
    ],
    "count": 2,
}


@pytest.fixture
def fast_limiter():
    return RateLimiter(rate=100.0, capacity=100)


@pytest.fixture
def client(fast_limiter):
    return OTXClient(api_key="test-key", rate_limiter=fast_limiter, timeout=5)


# ---------------------------------------------------------------------------
# Response parsing
# ---------------------------------------------------------------------------


class TestGetSubscribedPulses:
    @patch.object(OTXClient, "get")
    def test_returns_normalised_pulses(self, mock_get, client):
        mock_get.return_value = SAMPLE_SUBSCRIBED_RESPONSE
        pulses = client.get_subscribed_pulses(limit=10)

        assert len(pulses) == 1
        p = pulses[0]
        assert p["id"] == "abc123"
        assert p["name"] == "Malware Campaign X"
        assert p["tags"] == ["malware", "apt"]
        assert len(p["indicators"]) == 2
        assert p["created"] == "2026-01-10T00:00:00"

    @patch.object(OTXClient, "get")
    def test_empty_results(self, mock_get, client):
        mock_get.return_value = {"results": [], "count": 0}
        assert client.get_subscribed_pulses() == []

    @patch.object(OTXClient, "get")
    def test_handles_non_list_results(self, mock_get, client):
        mock_get.return_value = {"results": "bad"}
        assert client.get_subscribed_pulses() == []

    @patch.object(OTXClient, "get")
    def test_pagination_limit(self, mock_get, client):
        mock_get.return_value = {"results": [SAMPLE_PULSE] * 5, "count": 5}
        pulses = client.get_subscribed_pulses(limit=5)
        assert len(pulses) == 5
        call_params = mock_get.call_args[1].get("params") or mock_get.call_args[0][1]
        if isinstance(call_params, dict):
            assert call_params["limit"] == 5


class TestGetPulseIndicators:
    @patch.object(OTXClient, "get")
    def test_returns_indicators(self, mock_get, client):
        mock_get.return_value = SAMPLE_INDICATORS_RESPONSE
        indicators = client.get_pulse_indicators("abc123")

        assert len(indicators) == 2
        assert indicators[0]["indicator"] == "1.2.3.4"
        assert indicators[1]["type"] == "domain"

    def test_rejects_empty_pulse_id(self, client):
        with pytest.raises(ValueError, match="non-empty string"):
            client.get_pulse_indicators("")


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------


class TestErrorHandling:
    @patch.object(OTXClient, "_request")
    def test_401_raises_clear_message(self, mock_request, client):
        mock_request.side_effect = APIClientError(
            "401 Unauthorized", status_code=401
        )
        with pytest.raises(APIClientError, match="OTX authentication failed"):
            client.get("pulses/subscribed")

    @patch.object(OTXClient, "_request")
    def test_429_raises_clear_message(self, mock_request, client):
        mock_request.side_effect = APIClientError(
            "429 Too Many Requests", status_code=429
        )
        with pytest.raises(APIClientError, match="OTX rate limit exceeded"):
            client.get("pulses/subscribed")

    @patch.object(OTXClient, "_request")
    def test_other_errors_propagate(self, mock_request, client):
        mock_request.side_effect = APIClientError(
            "500 Server Error", status_code=500
        )
        with pytest.raises(APIClientError, match="500"):
            client.get("pulses/subscribed")
