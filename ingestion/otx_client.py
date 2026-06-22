"""
AlienVault OTX threat-feed client.

Fetches pulse subscriptions and indicators from the OTX REST API v1.
API key is loaded from ``config/settings.py`` — never hardcoded.
"""

import logging

from ingestion.base_client import BaseClient, APIClientError
from ingestion.rate_limiter import RateLimiter

logger = logging.getLogger(__name__)


class OTXClient(BaseClient):
    """Client for the AlienVault OTX API v1.

    Args:
        api_key: OTX API key (loaded from settings).
        base_url: OTX API root URL.
        rate_limiter: Controls request throughput.
        timeout: Per-request timeout in seconds.
    """

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://otx.alienvault.com/api/v1",
        rate_limiter: RateLimiter | None = None,
        timeout: int = 30,
    ) -> None:
        if rate_limiter is None:
            # 10 requests/minute → ~0.167 req/s
            rate_limiter = RateLimiter(rate=10.0 / 60.0, capacity=5)

        super().__init__(base_url, rate_limiter, timeout)
        self._api_key = api_key

    def get(self, endpoint: str, params: dict | None = None) -> dict:
        """Send a GET request with the OTX API key header.

        Raises:
            APIClientError: On 401 (bad key) or 429 (rate limit) with
                clear messages; other HTTP errors bubble up normally.
        """
        if self._api_key:
            self._session.headers["X-OTX-API-KEY"] = self._api_key

        try:
            return self._request("GET", endpoint, params=params)
        except APIClientError as exc:
            if exc.status_code == 401:
                raise APIClientError(
                    "OTX authentication failed — check OTX_API_KEY in .env",
                    status_code=401,
                ) from exc
            if exc.status_code == 429:
                raise APIClientError(
                    "OTX rate limit exceeded — reduce request frequency",
                    status_code=429,
                ) from exc
            raise

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get_subscribed_pulses(self, limit: int = 20) -> list[dict]:
        """Fetch the user's subscribed pulses.

        Args:
            limit: Maximum number of pulses to return.

        Returns:
            List of normalised pulse dicts.
        """
        params = {"limit": min(limit, 50)}
        data = self.get("pulses/subscribed", params=params)

        results_raw = data.get("results", [])
        if not isinstance(results_raw, list):
            logger.warning("OTX returned non-list results — returning empty.")
            return []

        return [self._normalize_pulse(p) for p in results_raw if isinstance(p, dict)]

    def get_pulse_indicators(self, pulse_id: str) -> list[dict]:
        """Fetch indicators for a specific pulse.

        Args:
            pulse_id: The OTX pulse identifier.

        Returns:
            List of indicator dicts.
        """
        if not pulse_id or not isinstance(pulse_id, str):
            raise ValueError("pulse_id must be a non-empty string")

        data = self.get(f"pulses/{pulse_id.strip()}/indicators")

        results_raw = data.get("results", [])
        if not isinstance(results_raw, list):
            return []

        return [
            self._normalize_indicator(ind)
            for ind in results_raw
            if isinstance(ind, dict)
        ]

    # ------------------------------------------------------------------
    # Normalisers
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_pulse(pulse: dict) -> dict:
        """Extract relevant fields from a raw OTX pulse."""
        indicators_raw = pulse.get("indicators", [])
        if not isinstance(indicators_raw, list):
            indicators_raw = []

        tags_raw = pulse.get("tags", [])
        if not isinstance(tags_raw, list):
            tags_raw = []

        return {
            "id": str(pulse.get("id", "") or ""),
            "name": str(pulse.get("name", "") or ""),
            "description": str(pulse.get("description", "") or ""),
            "tags": [str(t) for t in tags_raw if t],
            "indicators": indicators_raw,
            "created": str(pulse.get("created", "") or ""),
            "modified": str(pulse.get("modified", "") or ""),
        }

    @staticmethod
    def _normalize_indicator(indicator: dict) -> dict:
        """Extract relevant fields from a raw OTX indicator."""
        return {
            "id": str(indicator.get("id", "") or ""),
            "indicator": str(indicator.get("indicator", "") or ""),
            "type": str(indicator.get("type", "") or ""),
            "description": str(indicator.get("description", "") or ""),
        }
