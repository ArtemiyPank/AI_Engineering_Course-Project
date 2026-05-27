"""Asynchronous NVD CVE API 2.0 client.

Capabilities:

- :meth:`NVDClient.get_cve` — fetch a single record by CVE identifier
  (``GET /rest/json/cves/2.0?cveId=<id>``).

Authentication:

NVD provides an API key optionally; without a key the limit is 5 requests / 30 seconds,
with a key — 50 / 30 seconds. The key is passed via the ``apiKey`` HTTP header.

Retry: tenacity, 3 attempts, exponential backoff (1s -> 30s).
Retried on network errors, HTTP 5xx and 429 (rate-limit); other 4xx — no retry.
"""
from __future__ import annotations

from types import TracebackType

import httpx
from tenacity import (
    AsyncRetrying,
    retry_if_exception,
    stop_after_attempt,
    wait_exponential,
)

from libs.common.schemas.nvd import NvdCveItem, NvdCveResponse


def _is_retryable(exc: BaseException) -> bool:
    """Decide whether the request should be retried.

    Retry on:
    - httpx network errors (TransportError and subclasses);
    - HTTP 5xx;
    - HTTP 429 (rate-limit from NVD).

    Other 4xx — no retry.
    """
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        return status == 429 or 500 <= status < 600
    return isinstance(exc, httpx.TransportError)


class NVDClient:
    """NVD CVE API 2.0 client.

    If ``http_client`` is not provided — the client creates its own
    :class:`httpx.AsyncClient` and closes it on ``close()`` / on exit from the
    context manager. If provided externally — leaves lifecycle management to
    the calling code.

    ``api_key`` (optional) bumps the limit to 50 requests / 30 seconds and is
    added to the ``apiKey`` header of every request.
    """

    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(
        self,
        api_key: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = 30.0,
    ) -> None:
        self._api_key = api_key
        if http_client is None:
            self._client = httpx.AsyncClient(timeout=timeout)
            self._owns_client = True
        else:
            self._client = http_client
            self._owns_client = False

    # ------------------------------------------------------------------
    # API
    # ------------------------------------------------------------------
    async def get_cve(self, cve_id: str) -> NvdCveItem | None:
        """Get a single CVE record by identifier (e.g. ``CVE-2021-44228``).

        Returns :class:`NvdCveItem` or ``None`` if the CVE is not found.
        ``None`` is returned in two cases:

        - the server responded with 404;
        - the server responded with 200 and ``totalResults == 0`` (the standard NVD behavior).

        Raises :class:`httpx.HTTPStatusError` on other 4xx (after retrying on
        429/5xx — if that did not help).
        """
        params = {"cveId": cve_id}
        headers = self._build_headers()

        try:
            response = await self._request_with_retry(
                "GET", self.BASE_URL, params=params, headers=headers
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return None
            raise

        parsed = NvdCveResponse.model_validate_json(response.content)
        if parsed.totalResults == 0:
            return None
        return parsed.first_cve()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------
    def _build_headers(self) -> dict[str, str]:
        """Build request headers. ``apiKey`` is added only when present."""
        headers: dict[str, str] = {}
        if self._api_key:
            headers["apiKey"] = self._api_key
        return headers

    async def _request_with_retry(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        """Issue the request with retry per :func:`_is_retryable`."""
        retryer = AsyncRetrying(
            reraise=True,
            stop=stop_after_attempt(3),
            wait=wait_exponential(multiplier=1, min=1, max=30),
            retry=retry_if_exception(_is_retryable),
        )
        async for attempt in retryer:
            with attempt:
                response = await self._client.request(
                    method, url, params=params, headers=headers
                )
                response.raise_for_status()
                return response
        # tenacity reraise=True guarantees that we either returned a response
        # or raised an exception — we won't get here.
        raise RuntimeError("unreachable: AsyncRetrying with reraise=True")

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    async def close(self) -> None:
        """Close the HTTP client if it was created by this object."""
        if self._owns_client and not self._client.is_closed:
            await self._client.aclose()

    async def __aenter__(self) -> NVDClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()
