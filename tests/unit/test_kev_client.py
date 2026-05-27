"""Unit tests for the KEV client and Pydantic schemas (libs.common.clients.kev / libs.common.schemas.kev).

Data source — the CISA Known Exploited Vulnerabilities feed: one large JSON,
updated ~daily. Client strategy — download the whole feed, keep the parsed
catalog in instance memory and optionally the raw JSON in Redis.

We mock the network with respx, Redis — with unittest.mock.AsyncMock (no new dependency).
"""
from __future__ import annotations

from datetime import date, datetime
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
import respx

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)


def _load_fixture_bytes() -> bytes:
    return (FIXTURE_DIR / "kev_sample.json").read_bytes()


# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------
def test_kev_entry_parses_minimal_payload() -> None:
    """Minimal valid KevEntry: cveID + dateAdded."""
    from libs.common.schemas.kev import KevEntry

    payload = '{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}'
    entry = KevEntry.model_validate_json(payload)
    assert entry.cveID == "CVE-2021-44228"
    assert entry.dateAdded == date(2021, 12, 10)
    assert entry.vendorProject is None
    assert entry.product is None
    assert entry.dueDate is None
    assert entry.knownRansomwareCampaignUse is None
    assert entry.cwes == []


def test_kev_catalog_parses_minimal_payload() -> None:
    """Minimal valid catalog with a single vulnerability."""
    from libs.common.schemas.kev import KevCatalog

    payload = """
    {
        "count": 1,
        "vulnerabilities": [
            {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}
        ]
    }
    """
    catalog = KevCatalog.model_validate_json(payload)
    assert catalog.count == 1
    assert len(catalog.vulnerabilities) == 1
    assert catalog.vulnerabilities[0].cveID == "CVE-2021-44228"


def test_kev_catalog_parses_full_fixture() -> None:
    """Full fixture: 6 vulnerabilities, correct metadata."""
    from libs.common.schemas.kev import KevCatalog

    raw = (FIXTURE_DIR / "kev_sample.json").read_bytes()
    catalog = KevCatalog.model_validate_json(raw)

    assert catalog.title == "CISA Catalog of Known Exploited Vulnerabilities"
    assert catalog.catalogVersion == "2024.05.01"
    assert catalog.dateReleased == datetime.fromisoformat("2024-05-01T12:00:00+00:00")
    assert catalog.count == 6
    assert len(catalog.vulnerabilities) == 6

    log4shell = next(v for v in catalog.vulnerabilities if v.cveID == "CVE-2021-44228")
    assert log4shell.vendorProject == "Apache"
    assert log4shell.product == "Log4j2"
    assert log4shell.dateAdded == date(2021, 12, 10)
    assert log4shell.dueDate == date(2021, 12, 24)
    assert log4shell.cwes == ["CWE-917"]


def test_is_ransomware_use_property() -> None:
    """is_ransomware_use: True for 'Known', False for 'Unknown'/None/empty."""
    from libs.common.schemas.kev import KevEntry

    known = KevEntry(
        cveID="CVE-2021-44228",
        dateAdded=date(2021, 12, 10),
        knownRansomwareCampaignUse="Known",
    )
    unknown = KevEntry(
        cveID="CVE-2014-0160",
        dateAdded=date(2022, 5, 4),
        knownRansomwareCampaignUse="Unknown",
    )
    none = KevEntry(cveID="CVE-X", dateAdded=date(2024, 1, 1))
    # Case must not matter
    lower = KevEntry(
        cveID="CVE-Y",
        dateAdded=date(2024, 1, 1),
        knownRansomwareCampaignUse="known",
    )

    assert known.is_ransomware_use is True
    assert unknown.is_ransomware_use is False
    assert none.is_ransomware_use is False
    assert lower.is_ransomware_use is True


def test_index_by_cve_returns_dict_with_correct_lookup() -> None:
    """index_by_cve builds a dict {cveID: KevEntry}."""
    from libs.common.schemas.kev import KevCatalog

    catalog = KevCatalog.model_validate_json(_load_fixture_bytes())
    index = catalog.index_by_cve()

    assert isinstance(index, dict)
    assert len(index) == 6
    assert "CVE-2021-44228" in index
    assert index["CVE-2021-44228"].vendorProject == "Apache"
    assert "CVE-2017-0144" in index
    assert index["CVE-2017-0144"].product == "SMBv1"


def test_kev_entry_allows_extra_fields() -> None:
    """CISA adds new fields from time to time — extras must not break parsing."""
    from libs.common.schemas.kev import KevEntry

    payload = {
        "cveID": "CVE-2030-9999",
        "dateAdded": "2030-01-01",
        "some_future_field": {"foo": "bar"},
        "another_one": [1, 2, 3],
    }
    import json

    entry = KevEntry.model_validate_json(json.dumps(payload))
    assert entry.cveID == "CVE-2030-9999"


# ---------------------------------------------------------------------------
# KEVClient — fetch_catalog / lookup
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_fetch_catalog_returns_parsed_object() -> None:
    """respx mock -> fetch_catalog returns a KevCatalog."""
    from libs.common.clients.kev import KEVClient

    raw = _load_fixture_bytes()

    async with respx.mock(assert_all_called=True) as router:
        route = router.get(KEV_URL).respond(
            200, content=raw, headers={"Content-Type": "application/json"}
        )
        async with KEVClient() as client:
            catalog = await client.fetch_catalog()

        assert route.called
        assert catalog.count == 6
        assert len(catalog.vulnerabilities) == 6


@pytest.mark.asyncio
async def test_lookup_finds_existing_cve() -> None:
    """After fetch_catalog, lookup returns a KevEntry for a known CVE."""
    from libs.common.clients.kev import KEVClient

    raw = _load_fixture_bytes()

    async with respx.mock() as router:
        router.get(KEV_URL).respond(
            200, content=raw, headers={"Content-Type": "application/json"}
        )
        async with KEVClient() as client:
            entry = await client.lookup("CVE-2021-44228")

        assert entry is not None
        assert entry.cveID == "CVE-2021-44228"
        assert entry.vendorProject == "Apache"
        assert entry.is_ransomware_use is True


@pytest.mark.asyncio
async def test_lookup_returns_none_for_unknown_cve() -> None:
    """lookup for a missing CVE -> None."""
    from libs.common.clients.kev import KEVClient

    raw = _load_fixture_bytes()

    async with respx.mock() as router:
        router.get(KEV_URL).respond(
            200, content=raw, headers={"Content-Type": "application/json"}
        )
        async with KEVClient() as client:
            entry = await client.lookup("CVE-9999-99999")

        assert entry is None


@pytest.mark.asyncio
async def test_lookup_fetches_catalog_only_once_in_memory() -> None:
    """Two consecutive lookups — only one HTTP request (in-memory cache)."""
    from libs.common.clients.kev import KEVClient

    raw = _load_fixture_bytes()

    async with respx.mock() as router:
        route = router.get(KEV_URL).respond(
            200, content=raw, headers={"Content-Type": "application/json"}
        )
        async with KEVClient() as client:
            first = await client.lookup("CVE-2021-44228")
            second = await client.lookup("CVE-2017-0144")

        assert route.call_count == 1
        assert first is not None and first.cveID == "CVE-2021-44228"
        assert second is not None and second.cveID == "CVE-2017-0144"


# ---------------------------------------------------------------------------
# Redis cache (via AsyncMock)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_fetch_catalog_uses_redis_cache_on_hit() -> None:
    """If Redis.get returned bytes — no HTTP request is issued."""
    from libs.common.clients.kev import KEVClient

    raw = _load_fixture_bytes()
    fake_redis = AsyncMock()
    fake_redis.get.return_value = raw  # cache hit

    async with respx.mock(assert_all_called=False) as router:
        route = router.get(KEV_URL)
        # If someone hits HTTP — call_count will show it; otherwise the route
        # is simply not called, which is what we want.
        async with KEVClient(redis=fake_redis) as client:
            catalog = await client.fetch_catalog()

        assert route.call_count == 0
        fake_redis.get.assert_awaited_once_with("kev:catalog")
        fake_redis.set.assert_not_called()
        assert catalog.count == 6


@pytest.mark.asyncio
async def test_fetch_catalog_writes_to_redis_on_miss() -> None:
    """Redis.get returned None -> we go HTTP, then write to Redis with TTL."""
    from libs.common.clients.kev import KEVClient

    raw = _load_fixture_bytes()
    fake_redis = AsyncMock()
    fake_redis.get.return_value = None  # cache miss

    async with respx.mock() as router:
        route = router.get(KEV_URL).respond(
            200, content=raw, headers={"Content-Type": "application/json"}
        )
        async with KEVClient(redis=fake_redis, cache_ttl=3600) as client:
            catalog = await client.fetch_catalog()

        assert route.call_count == 1
        fake_redis.get.assert_awaited_once_with("kev:catalog")
        # We must write the raw JSON with TTL = cache_ttl
        fake_redis.set.assert_awaited_once()
        call_args = fake_redis.set.await_args
        assert call_args.args[0] == "kev:catalog"
        assert call_args.args[1] == raw
        # TTL is passed either as ex= or as a 3rd positional — accept both
        ex = call_args.kwargs.get("ex")
        assert ex == 3600
        assert catalog.count == 6


@pytest.mark.asyncio
async def test_refresh_ignores_cache_and_refetches() -> None:
    """refresh() ignores the Redis cache and refreshes it with new data."""
    from libs.common.clients.kev import KEVClient

    raw = _load_fixture_bytes()
    fake_redis = AsyncMock()
    # Even if there is something in cache — refresh must go to the network
    fake_redis.get.return_value = b'{"count": 0, "vulnerabilities": []}'

    async with respx.mock() as router:
        route = router.get(KEV_URL).respond(
            200, content=raw, headers={"Content-Type": "application/json"}
        )
        async with KEVClient(redis=fake_redis) as client:
            # First we warm up the in-memory cache with a starter value via lookup —
            # but it is the point that refresh looks neither at memory nor redis.
            catalog = await client.refresh()

        assert route.call_count == 1
        fake_redis.set.assert_awaited_once()
        assert catalog.count == 6


@pytest.mark.asyncio
async def test_refresh_updates_in_memory_catalog() -> None:
    """After refresh the subsequent lookup uses the fresh data without another HTTP."""
    from libs.common.clients.kev import KEVClient

    raw = _load_fixture_bytes()

    async with respx.mock() as router:
        route = router.get(KEV_URL).respond(
            200, content=raw, headers={"Content-Type": "application/json"}
        )
        async with KEVClient() as client:
            await client.refresh()
            entry = await client.lookup("CVE-2021-44228")

        # refresh + lookup — but lookup uses in-memory from refresh
        assert route.call_count == 1
        assert entry is not None
        assert entry.cveID == "CVE-2021-44228"


# ---------------------------------------------------------------------------
# Retry
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_fetch_catalog_retries_on_5xx_then_succeeds() -> None:
    """503 -> 503 -> 200: tenacity must retry."""
    from libs.common.clients.kev import KEVClient

    raw = _load_fixture_bytes()

    async with respx.mock() as router:
        route = router.get(KEV_URL)
        route.side_effect = [
            httpx.Response(503, text="service unavailable"),
            httpx.Response(503, text="service unavailable"),
            httpx.Response(
                200, content=raw, headers={"Content-Type": "application/json"}
            ),
        ]

        async with KEVClient() as client:
            catalog = await client.fetch_catalog()

        assert route.call_count == 3
        assert catalog.count == 6


@pytest.mark.asyncio
async def test_fetch_catalog_raises_on_404_without_retry() -> None:
    """4xx — no retry."""
    from libs.common.clients.kev import KEVClient

    async with respx.mock() as router:
        route = router.get(KEV_URL).respond(404, text="not found")

        async with KEVClient() as client:
            with pytest.raises(httpx.HTTPStatusError):
                await client.fetch_catalog()

        assert route.call_count == 1


# ---------------------------------------------------------------------------
# Context manager
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_context_manager_closes_http_client() -> None:
    from libs.common.clients.kev import KEVClient

    async with KEVClient() as client:
        assert client._client.is_closed is False  # type: ignore[attr-defined]
        inner = client._client  # type: ignore[attr-defined]

    assert inner.is_closed is True


@pytest.mark.asyncio
async def test_explicit_http_client_is_not_closed_by_client() -> None:
    """If httpx.AsyncClient is provided externally — the client does not close it."""
    from libs.common.clients.kev import KEVClient

    external = httpx.AsyncClient()
    try:
        client = KEVClient(http_client=external)
        await client.close()
        assert external.is_closed is False
    finally:
        await external.aclose()


@pytest.mark.asyncio
async def test_custom_feed_url_is_used() -> None:
    """A custom feed_url overrides DEFAULT_URL."""
    from libs.common.clients.kev import KEVClient

    raw = _load_fixture_bytes()
    custom_url = "https://example.invalid/feeds/kev.json"

    async with respx.mock() as router:
        route = router.get(custom_url).respond(
            200, content=raw, headers={"Content-Type": "application/json"}
        )
        async with KEVClient(feed_url=custom_url) as client:
            catalog = await client.fetch_catalog()

        assert route.called
        assert catalog.count == 6
