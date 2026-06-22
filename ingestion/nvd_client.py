"""
NVD CVE API client.

Fetches CVE records from the NVD REST API v2.0 and returns normalised dicts.
https://services.nvd.nist.gov/rest/json/cves/2.0
"""

import logging
from datetime import datetime

from ingestion.base_client import BaseClient, APIClientError
from ingestion.rate_limiter import RateLimiter

logger = logging.getLogger(__name__)

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json"


class NVDClient(BaseClient):
    """Client for the NIST NVD CVE API v2.0.

    Args:
        api_key: NVD API key (empty string for unauthenticated access).
        rate_limiter: Controls request throughput.
        timeout: Per-request timeout in seconds.
    """

    def __init__(
        self,
        api_key: str = "",
        rate_limiter: RateLimiter | None = None,
        timeout: int = 30,
    ) -> None:
        if rate_limiter is None:
            # NVD public rate: ~5 req/30s without key, ~50 req/30s with key
            rate = 1.6 if api_key else 0.16
            rate_limiter = RateLimiter(rate=rate, capacity=5)

        super().__init__(NVD_BASE_URL, rate_limiter, timeout)
        self._api_key = api_key

    def get(self, endpoint: str, params: dict | None = None) -> dict:
        """Send a GET request, injecting the API key header when present."""
        if self._api_key:
            self._session.headers["apiKey"] = self._api_key
        return self._request("GET", endpoint, params=params)

    def fetch_cves(
        self,
        start_date: datetime,
        end_date: datetime,
        start_index: int = 0,
        results_per_page: int = 100,
    ) -> list[dict]:
        """Fetch CVEs published in the given date range.

        Args:
            start_date: Inclusive start of the publication window.
            end_date: Inclusive end of the publication window.
            start_index: Pagination offset.
            results_per_page: Page size (max 2000 per NVD docs).

        Returns:
            A list of normalised CVE dicts.
        """
        date_fmt = "%Y-%m-%dT%H:%M:%S.%f"
        params = {
            "pubStartDate": start_date.strftime(date_fmt),
            "pubEndDate": end_date.strftime(date_fmt),
            "startIndex": start_index,
            "resultsPerPage": min(results_per_page, 2000),
        }

        data = self.get("cves/2.0", params=params)
        vulnerabilities = data.get("vulnerabilities", [])
        return [self._normalize(item) for item in vulnerabilities]

    @staticmethod
    def _normalize(item: dict) -> dict:
        """Extract relevant fields from a raw NVD vulnerability wrapper.

        Returns a flat dict with: id, description, cvss_score,
        published_date, references.
        """
        cve = item.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN")

        # Description — prefer English
        descriptions = cve.get("descriptions", [])
        description = ""
        for desc in descriptions:
            if isinstance(desc, dict) and desc.get("lang") == "en":
                description = desc.get("value", "")
                break
        if not description and descriptions:
            first = descriptions[0]
            if isinstance(first, dict):
                description = first.get("value", "")

        # CVSS score — try v3.1, then v3.0, then v2.0
        cvss_score: float | None = None
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(key, [])
            if metric_list and isinstance(metric_list, list):
                cvss_data = metric_list[0].get("cvssData", {})
                score = cvss_data.get("baseScore")
                if score is not None:
                    cvss_score = float(score)
                    break

        # References
        raw_refs = cve.get("references", [])
        references = [
            ref.get("url", "")
            for ref in raw_refs
            if isinstance(ref, dict) and ref.get("url")
        ]

        return {
            "id": cve_id,
            "description": description,
            "cvss_score": cvss_score,
            "published_date": cve.get("published", ""),
            "references": references,
        }
