"""
AbuseIPDB threat-feed client.

Fetches blacklist data and IP reports from the AbuseIPDB REST API v2.
API key is loaded from ``config/settings.py`` — never hardcoded.
"""

import ipaddress
import logging

from ingestion.base_client import BaseClient, APIClientError
from ingestion.rate_limiter import RateLimiter

logger = logging.getLogger(__name__)


def _validate_ip(ip_address: str) -> str:
    """Validate and return a normalised IP address string.

    Raises:
        ValueError: If *ip_address* is not a valid IPv4/IPv6 address.
    """
    try:
        return str(ipaddress.ip_address(ip_address.strip()))
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"Invalid IP address: {ip_address!r}") from exc


class AbuseIPDBClient(BaseClient):
    """Client for the AbuseIPDB API v2.

    Args:
        api_key: AbuseIPDB API key (loaded from settings).
        base_url: AbuseIPDB API root URL.
        rate_limiter: Controls request throughput.
        timeout: Per-request timeout in seconds.
    """

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://api.abuseipdb.com/api/v2",
        rate_limiter: RateLimiter | None = None,
        timeout: int = 30,
    ) -> None:
        if rate_limiter is None:
            # 5 requests/minute → ~0.083 req/s
            rate_limiter = RateLimiter(rate=5.0 / 60.0, capacity=3)

        super().__init__(base_url, rate_limiter, timeout)
        self._api_key = api_key

    def get(self, endpoint: str, params: dict | None = None) -> dict:
        """Send a GET request with the AbuseIPDB API key header.

        Raises:
            APIClientError: On 402 (quota exceeded) with a clear message;
                other HTTP errors bubble up normally.
        """
        self._session.headers["Key"] = self._api_key
        self._session.headers["Accept"] = "application/json"

        try:
            return self._request("GET", endpoint, params=params)
        except APIClientError as exc:
            if exc.status_code == 402:
                raise APIClientError(
                    "AbuseIPDB quota exceeded — upgrade plan or wait for reset",
                    status_code=402,
                ) from exc
            raise

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get_blacklist(
        self, confidence_minimum: int = 90, limit: int = 100
    ) -> list[dict]:
        """Fetch the AbuseIPDB blacklist.

        Args:
            confidence_minimum: Minimum abuse confidence score (0-100).
            limit: Maximum entries to return.

        Returns:
            List of normalised blacklist-entry dicts.
        """
        params = {
            "confidenceMinimum": max(0, min(confidence_minimum, 100)),
            "limit": max(1, min(limit, 10000)),
        }
        data = self.get("blacklist", params=params)

        entries = data.get("data", [])
        if not isinstance(entries, list):
            logger.warning("AbuseIPDB returned non-list data — returning empty.")
            return []

        return [self._normalize_entry(e) for e in entries if isinstance(e, dict)]

    def check_ip(self, ip_address: str) -> dict:
        """Look up a single IP address.

        Args:
            ip_address: IPv4 or IPv6 address to check.

        Returns:
            Normalised report dict.

        Raises:
            ValueError: If *ip_address* is not a valid IP.
        """
        validated_ip = _validate_ip(ip_address)
        params = {"ipAddress": validated_ip, "maxAgeInDays": 90}
        data = self.get("check", params=params)

        report = data.get("data", {})
        if not isinstance(report, dict):
            return {}

        return self._normalize_report(report)

    # ------------------------------------------------------------------
    # Normalisers
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_entry(entry: dict) -> dict:
        """Normalise a blacklist entry."""
        return {
            "ipAddress": str(entry.get("ipAddress", "") or ""),
            "abuseConfidenceScore": entry.get("abuseConfidenceScore", 0),
            "countryCode": str(entry.get("countryCode", "") or ""),
        }

    @staticmethod
    def _normalize_report(report: dict) -> dict:
        """Normalise a single-IP check report."""
        return {
            "ipAddress": str(report.get("ipAddress", "") or ""),
            "abuseConfidenceScore": report.get("abuseConfidenceScore", 0),
            "countryCode": str(report.get("countryCode", "") or ""),
            "isp": str(report.get("isp", "") or ""),
            "domain": str(report.get("domain", "") or ""),
            "totalReports": report.get("totalReports", 0),
            "lastReportedAt": str(report.get("lastReportedAt", "") or ""),
        }
