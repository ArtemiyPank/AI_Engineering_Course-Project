"""Asynchronous OSV.dev API client.

Capabilities:

- :meth:`OSVClient.get_vuln` — fetch a single record by identifier
  (``GET /v1/vulns/{id}``);
- :meth:`OSVClient.stream_ecosystem` — download the archive of an entire
  ecosystem (``<ecosystem>/all.zip`` from GCS) and iterate over
  :class:`~libs.common.schemas.osv.OsvVulnerability`.

Retry: tenacity, 3 attempts, exponential backoff (1s -> 30s),
retried on network errors and HTTP 5xx; 4xx — no retry.
"""
from __future__ import annotations

import io
import zipfile
from collections.abc import AsyncIterator
from types import TracebackType

import httpx
from tenacity import (
    AsyncRetrying,
    retry_if_exception,
    stop_after_attempt,
    wait_exponential,
)

from libs.common.schemas.osv import OsvVulnerability


def _is_retryable(exc: BaseException) -> bool:
    """Decide whether the request should be retried.

    Retry on:
    - httpx network errors (TransportError, TimeoutException, ConnectError, ...);
    - HTTP 5xx (via :class:`httpx.HTTPStatusError`).

    Do not retry on 4xx — those are request errors, retrying will not help.
    """
    if isinstance(exc, httpx.HTTPStatusError):
        return 500 <= exc.response.status_code < 600
    return isinstance(exc, httpx.TransportError)


class OSVClient:
    """OSV.dev client.

    If ``http_client`` is not provided — the client creates its own
    :class:`httpx.AsyncClient` and closes it on ``close()`` / on exit from the
    context manager. If provided externally — leaves lifecycle management to
    the calling code.
    """

    BASE_URL = "https://api.osv.dev"
    STORAGE_BASE = "https://osv-vulnerabilities.storage.googleapis.com"

    def __init__(
        self,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = 30.0,
    ) -> None:
        if http_client is None:
            self._client = httpx.AsyncClient(timeout=timeout)
            self._owns_client = True
        else:
            self._client = http_client
            self._owns_client = False

    # ------------------------------------------------------------------
    # API
    # ------------------------------------------------------------------
    async def get_vuln(self, vuln_id: str) -> OsvVulnerability:
        """Fetch a single vulnerability by identifier (GHSA-..., CVE-..., etc.).

        Raises :class:`httpx.HTTPStatusError` on 4xx/5xx (with retry on 5xx).
        """
        url = f"{self.BASE_URL}/v1/vulns/{vuln_id}"
        response = await self._request_with_retry("GET", url)
        return OsvVulnerability.model_validate_json(response.content)

    async def stream_ecosystem(self, ecosystem: str) -> AsyncIterator[OsvVulnerability]:
        """Download an ecosystem archive and yield each record.

        Example values for ``ecosystem``: ``"PyPI"``, ``"npm"``, ``"Maven"``,
        ``"Go"``, ``"RubyGems"``, ``"NuGet"``, ``"crates.io"``.

        The archive is downloaded fully into memory: for PyPI this is ~50MB as
        of 2024-2025. If the size grows over time — we can switch to streaming
        unpack or to the GCS streaming API.
        """
        url = f"{self.STORAGE_BASE}/{ecosystem}/all.zip"
        response = await self._request_with_retry("GET", url)
        buf = io.BytesIO(response.content)

        with zipfile.ZipFile(buf) as zf:
            for name in zf.namelist():
                if not name.endswith(".json"):
                    continue
                with zf.open(name) as fp:
                    yield OsvVulnerability.model_validate_json(fp.read())

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------
    async def _request_with_retry(self, method: str, url: str) -> httpx.Response:
        """Issue the request with retry per :func:`_is_retryable`."""
        retryer = AsyncRetrying(
            reraise=True,
            stop=stop_after_attempt(3),
            wait=wait_exponential(multiplier=1, min=1, max=30),
            retry=retry_if_exception(_is_retryable),
        )
        async for attempt in retryer:
            with attempt:
                response = await self._client.request(method, url)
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

    async def __aenter__(self) -> OSVClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()
