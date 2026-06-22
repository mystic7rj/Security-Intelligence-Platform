"""
Abstract base class for all API clients.

Provides rate-limited requests with retry logic and structured error handling.
Subclasses implement ``get()`` to define endpoint-specific behaviour.
"""

import abc
import logging
import time

import requests

from ingestion.rate_limiter import RateLimiter

logger = logging.getLogger(__name__)

MAX_RETRIES = 3
BACKOFF_FACTOR = 2.0


class APIClientError(Exception):
    """Raised when an API request fails after all retries."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class BaseClient(abc.ABC):
    """Abstract API client with rate limiting and retry logic.

    Args:
        base_url: Root URL of the API (no trailing slash).
        rate_limiter: A ``RateLimiter`` instance governing request throughput.
        timeout: Per-request timeout in seconds.
    """

    def __init__(
        self,
        base_url: str,
        rate_limiter: RateLimiter,
        timeout: int = 30,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._rate_limiter = rate_limiter
        self._timeout = timeout
        self._session = requests.Session()

    @abc.abstractmethod
    def get(self, endpoint: str, params: dict | None = None) -> dict:
        """Fetch data from an endpoint. Subclasses must implement this."""

    def _request(
        self,
        method: str,
        endpoint: str,
        params: dict | None = None,
    ) -> dict:
        """Execute an HTTP request with rate limiting and retries.

        Returns:
            Parsed JSON response as a dict.

        Raises:
            APIClientError: After all retry attempts are exhausted.
        """
        url = f"{self._base_url}/{endpoint.lstrip('/')}"
        last_exc: Exception | None = None

        for attempt in range(1, MAX_RETRIES + 1):
            self._rate_limiter.acquire()
            try:
                response = self._session.request(
                    method,
                    url,
                    params=params,
                    timeout=self._timeout,
                )
                response.raise_for_status()
                data = response.json()
                if not isinstance(data, dict):
                    raise APIClientError(
                        f"Expected JSON object, got {type(data).__name__}"
                    )
                return data

            except requests.exceptions.HTTPError as exc:
                status = exc.response.status_code if exc.response is not None else None
                logger.warning(
                    "HTTP %s on attempt %d/%d for %s",
                    status,
                    attempt,
                    MAX_RETRIES,
                    url,
                )
                last_exc = exc
                if status is not None and status < 500:
                    raise APIClientError(str(exc), status_code=status) from exc

            except requests.exceptions.RequestException as exc:
                logger.warning(
                    "Request error on attempt %d/%d for %s: %s",
                    attempt,
                    MAX_RETRIES,
                    url,
                    exc,
                )
                last_exc = exc

            if attempt < MAX_RETRIES:
                sleep_time = BACKOFF_FACTOR ** attempt
                logger.info("Retrying in %.1fs …", sleep_time)
                time.sleep(sleep_time)

        raise APIClientError(
            f"All {MAX_RETRIES} attempts failed for {url}: {last_exc}"
        ) from last_exc

    def close(self) -> None:
        """Close the underlying HTTP session."""
        self._session.close()
