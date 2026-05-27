"""Asynchronous client for the CISA KEV (Known Exploited Vulnerabilities) feed.

KEV is a single large JSON file (~1 MB as of 2024-2025), updated by CISA
roughly once per day. Client strategy:

- download the feed in full;
- keep the parsed catalog in instance memory (avoid re-parsing on every lookup);
- optionally store the *raw* JSON in Redis with TTL — this allows reuse of the
  download between processes/workers.

Two-level cache:

1. **In-memory** (per :class:`KEVClient` instance) — :attr:`_catalog`.
   Not cleared until :meth:`refresh` or :meth:`close` is called.
2. **Redis** (optional) — JSON bytes under ``cache_key``, TTL ``cache_ttl``.

For :meth:`fetch_catalog` the priority is: in-memory -> Redis -> HTTP.
:meth:`refresh` ignores *both* cache levels.

Retry: tenacity, 3 attempts, exponential backoff (1s -> 30s);
retried on network errors and HTTP 5xx — 4xx without retry.
"""
from __future__ import annotations

from types import TracebackType
from typing import TYPE_CHECKING

import httpx
from tenacity import (
    AsyncRetrying,
    retry_if_exception,
    stop_after_attempt,
    wait_exponential,
)

from libs.common.schemas.kev import KevCatalog, KevEntry

if TYPE_CHECKING:
    from redis.asyncio import Redis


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


class KEVClient:
    """Client for the CISA KEV feed.

    If ``http_client`` is not provided — the client creates its own
    :class:`httpx.AsyncClient` and closes it on ``close()`` / on exit from
    the context manager. If provided externally — leaves lifecycle
    management to the caller.

    ``redis`` — optional async Redis client (``redis.asyncio.Redis``).
    Used only for caching the raw JSON; its lifecycle is always managed
    externally.
    """

    DEFAULT_URL = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )

    def __init__(
        self,
        feed_url: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = 30.0,
        redis: Redis | None = None,
        cache_ttl: int = 6 * 3600,
        cache_key: str = "kev:catalog",
    ) -> None:
        self._feed_url = feed_url or self.DEFAULT_URL

        if http_client is None:
            self._client = httpx.AsyncClient(timeout=timeout)
            self._owns_client = True
        else:
            self._client = http_client
            self._owns_client = False

        self._redis = redis
        self._cache_ttl = cache_ttl
        self._cache_key = cache_key

        # In-memory cache: parsed KevCatalog (with an already-built index).
        self._catalog: KevCatalog | None = None
        self._index: dict[str, KevEntry] | None = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    async def fetch_catalog(self) -> KevCatalog:
        """Get the KEV catalog (in-memory -> Redis -> HTTP).

        After the first successful call, the next ones are instant
        (in-memory) until :meth:`refresh` is called.
        """
        if self._catalog is not None:
            return self._catalog

        # Level 2: Redis.
        if self._redis is not None:
            cached: bytes | None = await self._redis.get(self._cache_key)
            if cached is not None:
                self._set_catalog(KevCatalog.model_validate_json(cached))
                # type checker: after _set_catalog _catalog is not None
                assert self._catalog is not None
                return self._catalog

        # Level 3: HTTP.
        raw = await self._download()
        if self._redis is not None:
            await self._redis.set(self._cache_key, raw, ex=self._cache_ttl)

        self._set_catalog(KevCatalog.model_validate_json(raw))
        assert self._catalog is not None
        return self._catalog

    async def lookup(self, cve_id: str) -> KevEntry | None:
        """Find a KEV entry by CVE id or return ``None``.

        Lazy: on the first call downloads the catalog; subsequent calls use
        the in-memory index.
        """
        if self._index is None:
            await self.fetch_catalog()
        # _index is guaranteed to be initialized by _set_catalog
        assert self._index is not None
        return self._index.get(cve_id)

    async def refresh(self) -> KevCatalog:
        """Force a re-download of the feed, ignoring both cache levels.

        Updates in-memory and (if set) Redis with the fresh data.
        """
        # Reset in-memory so a concurrent lookup does not serve stale data.
        self._catalog = None
        self._index = None

        raw = await self._download()
        if self._redis is not None:
            await self._redis.set(self._cache_key, raw, ex=self._cache_ttl)

        self._set_catalog(KevCatalog.model_validate_json(raw))
        assert self._catalog is not None
        return self._catalog

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------
    def _set_catalog(self, catalog: KevCatalog) -> None:
        """Remember the parsed catalog and rebuild the index."""
        self._catalog = catalog
        self._index = catalog.index_by_cve()

    async def _download(self) -> bytes:
        """Download the entire feed, returning the raw bytes (for cache + parsing)."""
        response = await self._request_with_retry("GET", self._feed_url)
        return response.content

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

    async def __aenter__(self) -> KEVClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()
