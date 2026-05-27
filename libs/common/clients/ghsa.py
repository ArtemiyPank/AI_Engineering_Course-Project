"""Asynchronous client for GitHub Security Advisories (GHSA) via the GraphQL API.

Endpoint: ``POST https://api.github.com/graphql``. Authorization via
``Authorization: Bearer <github_token>`` is required — GraphQL does not
work anonymously even for public advisories.

GraphQL specifics:
- HTTP 200 does not mean success: the response body may contain ``errors`` —
  in that case :meth:`GHSAClient.get_advisory` raises :class:`RuntimeError`.
- When an advisory does not exist, GitHub returns ``data.securityAdvisory: null``
  — this is not an error, :meth:`get_advisory` returns ``None``.

Retry: tenacity, 3 attempts, exponential backoff (1s -> 30s).
Retried on network errors and HTTP 5xx; 4xx — no retry.
"""
from __future__ import annotations

import json
from types import TracebackType
from typing import Any

import httpx
from tenacity import (
    AsyncRetrying,
    retry_if_exception,
    stop_after_attempt,
    wait_exponential,
)

from libs.common.schemas.ghsa import GhsaAdvisory

_ADVISORY_QUERY = """
query($ghsaId: String!) {
  securityAdvisory(ghsaId: $ghsaId) {
    ghsaId
    summary
    description
    severity
    publishedAt
    updatedAt
    withdrawnAt
    cvss {
      score
      vectorString
    }
    cwes(first: 10) {
      nodes { cweId name description }
    }
    identifiers {
      type
      value
    }
    references {
      url
    }
    vulnerabilities(first: 50) {
      nodes {
        package { ecosystem name }
        firstPatchedVersion { identifier }
        vulnerableVersionRange
      }
    }
  }
}
""".strip()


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


class GHSAClient:
    """GHSA / GitHub GraphQL client.

    :param token: GitHub Personal Access Token. Required; without it GraphQL
        returns 401. ``None`` -> :class:`ValueError`.
    :param http_client: external :class:`httpx.AsyncClient`. If not provided —
        a private one is created and closed in :meth:`close`/``__aexit__``.
    :param timeout: httpx timeout (applies only to the owned client).
    """

    BASE_URL = "https://api.github.com/graphql"

    def __init__(
        self,
        token: str | None,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = 30.0,
    ) -> None:
        if not token:
            raise ValueError("GHSAClient requires a non-empty GitHub token")
        self._token = token

        if http_client is None:
            self._client = httpx.AsyncClient(timeout=timeout)
            self._owns_client = True
        else:
            self._client = http_client
            self._owns_client = False

    # ------------------------------------------------------------------
    # API
    # ------------------------------------------------------------------
    async def get_advisory(self, ghsa_id: str) -> GhsaAdvisory | None:
        """Fetch a single advisory by its GHSA identifier.

        Returns :class:`GhsaAdvisory` or ``None`` if GitHub responded with
        ``data.securityAdvisory == null`` (the advisory does not exist or is hidden).

        Raises:
        - :class:`httpx.HTTPStatusError` on HTTP 4xx (no retry) and on 5xx
          after 3 failed attempts.
        - :class:`RuntimeError` if GraphQL returned HTTP 200 with a non-empty
          ``errors`` array.
        """
        payload = {
            "query": _ADVISORY_QUERY,
            "variables": {"ghsaId": ghsa_id},
        }
        response = await self._request_with_retry(payload)
        body = response.json()

        errors = body.get("errors")
        if errors:
            raise RuntimeError(_format_graphql_errors(errors))

        data = body.get("data") or {}
        advisory_raw = data.get("securityAdvisory")
        if advisory_raw is None:
            return None
        return GhsaAdvisory.from_graphql(advisory_raw)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------
    async def _request_with_retry(self, payload: dict[str, Any]) -> httpx.Response:
        """POST to the GraphQL endpoint with retry per :func:`_is_retryable`."""
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        body = json.dumps(payload).encode("utf-8")

        retryer = AsyncRetrying(
            reraise=True,
            stop=stop_after_attempt(3),
            wait=wait_exponential(multiplier=1, min=1, max=30),
            retry=retry_if_exception(_is_retryable),
        )
        async for attempt in retryer:
            with attempt:
                response = await self._client.request(
                    "POST",
                    self.BASE_URL,
                    headers=headers,
                    content=body,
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

    async def __aenter__(self) -> GHSAClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()


def _format_graphql_errors(errors: list[dict[str, Any]]) -> str:
    """Build an informative message from a GraphQL errors array."""
    parts: list[str] = []
    for err in errors:
        msg = err.get("message") or "unknown error"
        err_type = err.get("type")
        parts.append(f"[{err_type}] {msg}" if err_type else msg)
    return "GitHub GraphQL returned errors: " + "; ".join(parts)
