"""OpenAI-compatible HTTP client wrapper with retry/error handling."""

from __future__ import annotations

import time

import httpx

from config.settings import get_settings


class ConfigurationError(Exception):
    """Raised when LLM client configuration is missing or invalid."""


class LLMClient:
    """Thin LLM HTTP client with OpenAI-compatible chat completion API."""

    def __init__(self) -> None:
        self._settings = get_settings()
        if not self._settings.LLM_API_KEY:
            raise ConfigurationError(
                "LLM_API_KEY is not configured. Add `LLM_API_KEY=<your_key>` to `.env`."
            )

    def _request(self, system_prompt: str, user_prompt: str) -> str:
        if not isinstance(system_prompt, str) or not system_prompt.strip():
            raise ValueError("system_prompt must be a non-empty string.")
        if not isinstance(user_prompt, str) or not user_prompt.strip():
            raise ValueError("user_prompt must be a non-empty string.")

        url = f"{self._settings.LLM_BASE_URL.rstrip('/')}/chat/completions"
        payload = {
            "model": self._settings.LLM_MODEL,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": int(self._settings.LLM_MAX_TOKENS),
            "temperature": float(self._settings.LLM_TEMPERATURE),
        }
        headers = {
            "Authorization": f"Bearer {self._settings.LLM_API_KEY}",
            "Content-Type": "application/json",
        }

        timeout = float(self._settings.REQUEST_TIMEOUT)
        with httpx.Client(timeout=timeout) as client:
            response = client.post(url, json=payload, headers=headers)

        if response.status_code == 401:
            raise PermissionError("LLM authentication failed (401). Check LLM_API_KEY.")
        if response.status_code == 429:
            raise RuntimeError("LLM rate limited (429).")
        if response.status_code >= 500:
            raise RuntimeError(f"LLM server error ({response.status_code}).")
        if response.status_code >= 400:
            raise RuntimeError(f"LLM request failed ({response.status_code}).")

        body = response.json()
        choices = body.get("choices", [])
        if not choices:
            raise RuntimeError("LLM response missing choices.")

        message = choices[0].get("message", {})
        content = message.get("content", "")
        if not isinstance(content, str) or not content.strip():
            raise RuntimeError("LLM response content is empty or invalid.")
        return content.strip()

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        """Run one completion call and return generated text."""
        return self._request(system_prompt=system_prompt, user_prompt=user_prompt)

    def complete_with_retry(
        self,
        system_prompt: str,
        user_prompt: str,
        max_retries: int = 3,
    ) -> str:
        """Retry completion on 429/5xx with linear backoff."""
        retries = int(max_retries)
        if retries < 0:
            retries = 0

        last_error: Exception | None = None
        for attempt in range(retries + 1):
            try:
                return self._request(system_prompt=system_prompt, user_prompt=user_prompt)
            except PermissionError:
                raise
            except RuntimeError as exc:
                message = str(exc)
                retryable = ("429" in message) or ("server error" in message.lower())
                if not retryable or attempt == retries:
                    raise
                last_error = exc
                time.sleep(attempt + 1)

        if last_error is not None:
            raise last_error
        raise RuntimeError("LLM completion failed unexpectedly.")

