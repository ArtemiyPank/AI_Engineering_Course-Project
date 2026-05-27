"""Unit tests for the NVD CVE API client and the Pydantic schemas.

Style and patterns mirror ``tests/unit/test_osv_client.py``: respx for mocking
httpx calls, fixtures in ``tests/fixtures/``.
"""
from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------
def test_nvd_cve_item_parses_payload_with_cvss_v31() -> None:
    """primary_cvss returns V3.1 if present."""
    from libs.common.schemas.nvd import NvdCveResponse

    raw = (FIXTURE_DIR / "nvd_log4shell.json").read_text(encoding="utf-8")
    resp = NvdCveResponse.model_validate_json(raw)

    cve = resp.first_cve()
    assert cve is not None
    assert cve.id == "CVE-2021-44228"

    primary = cve.primary_cvss
    assert primary is not None
    assert primary.version == "3.1"
    assert primary.baseScore == 10.0
    assert primary.vectorString.startswith("CVSS:3.1/")
    assert primary.baseSeverity == "CRITICAL"


def test_nvd_cve_item_falls_back_to_v2_when_only_v2_present() -> None:
    """If metrics only contains V2 — primary_cvss returns V2."""
    from libs.common.schemas.nvd import NvdCveItem

    payload = {
        "id": "CVE-2010-0001",
        "published": "2010-01-01T00:00:00.000",
        "lastModified": "2010-02-01T00:00:00.000",
        "descriptions": [{"lang": "en", "value": "Old CVE"}],
        "metrics": {
            "cvssMetricV2": [
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "2.0",
                        "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P",
                        "baseScore": 7.5,
                    },
                }
            ]
        },
    }
    cve = NvdCveItem.model_validate_json(json.dumps(payload))
    primary = cve.primary_cvss
    assert primary is not None
    assert primary.version == "2.0"
    assert primary.baseScore == 7.5


def test_primary_cvss_priority_order_v40_over_v31() -> None:
    """V4.0 > V3.1 > V3.0 > V2 — pick the first one found along this chain."""
    from libs.common.schemas.nvd import NvdCveItem

    payload = {
        "id": "CVE-2025-0001",
        "published": "2025-01-01T00:00:00.000",
        "lastModified": "2025-01-02T00:00:00.000",
        "descriptions": [{"lang": "en", "value": "Future CVE"}],
        "metrics": {
            "cvssMetricV40": [
                {
                    "cvssData": {
                        "version": "4.0",
                        "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                        "baseScore": 9.8,
                    }
                }
            ],
            "cvssMetricV31": [
                {
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "baseScore": 8.0,
                    }
                }
            ],
        },
    }
    cve = NvdCveItem.model_validate_json(json.dumps(payload))
    primary = cve.primary_cvss
    assert primary is not None
    assert primary.version == "4.0"
    assert primary.baseScore == 9.8


def test_english_description_filters_by_lang() -> None:
    """english_description returns the string with lang == 'en'."""
    from libs.common.schemas.nvd import NvdCveResponse

    raw = (FIXTURE_DIR / "nvd_log4shell.json").read_text(encoding="utf-8")
    resp = NvdCveResponse.model_validate_json(raw)
    cve = resp.first_cve()
    assert cve is not None

    desc = cve.english_description
    assert desc is not None
    assert "Apache Log4j2" in desc


def test_english_description_none_when_no_english() -> None:
    from libs.common.schemas.nvd import NvdCveItem

    payload = {
        "id": "CVE-2024-0002",
        "published": "2024-01-01T00:00:00.000",
        "lastModified": "2024-01-02T00:00:00.000",
        "descriptions": [{"lang": "es", "value": "solo en espanol"}],
    }
    cve = NvdCveItem.model_validate_json(json.dumps(payload))
    assert cve.english_description is None


def test_nvd_response_first_cve_none_for_empty() -> None:
    from libs.common.schemas.nvd import NvdCveResponse

    payload = {
        "resultsPerPage": 0,
        "startIndex": 0,
        "totalResults": 0,
        "vulnerabilities": [],
    }
    resp = NvdCveResponse.model_validate_json(json.dumps(payload))
    assert resp.first_cve() is None


def test_nvd_extra_fields_allowed() -> None:
    """The NVD payload may evolve — extra fields must not break parsing."""
    from libs.common.schemas.nvd import NvdCveItem

    payload = {
        "id": "CVE-2099-9999",
        "published": "2099-01-01T00:00:00.000",
        "lastModified": "2099-01-02T00:00:00.000",
        "descriptions": [],
        "future_field_2030": {"foo": "bar"},
    }
    cve = NvdCveItem.model_validate_json(json.dumps(payload))
    assert cve.id == "CVE-2099-9999"


# ---------------------------------------------------------------------------
# NVDClient — get_cve
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_get_cve_returns_parsed_item() -> None:
    from libs.common.clients.nvd import NVDClient

    raw = (FIXTURE_DIR / "nvd_log4shell.json").read_text(encoding="utf-8")
    cve_id = "CVE-2021-44228"

    async with respx.mock(assert_all_called=True) as router:
        route = router.get(NVD_URL, params={"cveId": cve_id}).respond(
            200, content=raw, headers={"Content-Type": "application/json"}
        )
        async with NVDClient() as client:
            cve = await client.get_cve(cve_id)

        assert route.called
        assert cve is not None
        assert cve.id == cve_id
        assert cve.english_description is not None
        primary = cve.primary_cvss
        assert primary is not None and primary.baseScore == 10.0


@pytest.mark.asyncio
async def test_get_cve_with_api_key_sends_header() -> None:
    from libs.common.clients.nvd import NVDClient

    raw = (FIXTURE_DIR / "nvd_log4shell.json").read_text(encoding="utf-8")
    cve_id = "CVE-2021-44228"

    async with respx.mock(assert_all_called=True) as router:
        route = router.get(NVD_URL, params={"cveId": cve_id}).respond(
            200, content=raw, headers={"Content-Type": "application/json"}
        )
        async with NVDClient(api_key="super-secret-key") as client:
            cve = await client.get_cve(cve_id)

        assert cve is not None
        assert route.called
        # The apiKey header must be present.
        sent = route.calls.last.request
        assert sent.headers.get("apiKey") == "super-secret-key"


@pytest.mark.asyncio
async def test_get_cve_without_api_key_omits_header() -> None:
    from libs.common.clients.nvd import NVDClient

    raw = (FIXTURE_DIR / "nvd_log4shell.json").read_text(encoding="utf-8")
    cve_id = "CVE-2021-44228"

    async with respx.mock(assert_all_called=True) as router:
        route = router.get(NVD_URL, params={"cveId": cve_id}).respond(
            200, content=raw, headers={"Content-Type": "application/json"}
        )
        async with NVDClient() as client:
            cve = await client.get_cve(cve_id)

        assert cve is not None
        sent = route.calls.last.request
        assert "apiKey" not in sent.headers


@pytest.mark.asyncio
async def test_get_cve_retries_on_503_then_succeeds() -> None:
    """503 -> 200: tenacity retries, ending in success."""
    from libs.common.clients.nvd import NVDClient

    raw = (FIXTURE_DIR / "nvd_log4shell.json").read_text(encoding="utf-8")
    cve_id = "CVE-2021-44228"

    async with respx.mock() as router:
        route = router.get(NVD_URL, params={"cveId": cve_id})
        route.side_effect = [
            httpx.Response(503, text="service unavailable"),
            httpx.Response(
                200, content=raw, headers={"Content-Type": "application/json"}
            ),
        ]

        async with NVDClient() as client:
            cve = await client.get_cve(cve_id)

        assert route.call_count == 2
        assert cve is not None
        assert cve.id == cve_id


@pytest.mark.asyncio
async def test_get_cve_retries_on_429_then_succeeds() -> None:
    """429 (rate-limit) is also retried."""
    from libs.common.clients.nvd import NVDClient

    raw = (FIXTURE_DIR / "nvd_log4shell.json").read_text(encoding="utf-8")
    cve_id = "CVE-2021-44228"

    async with respx.mock() as router:
        route = router.get(NVD_URL, params={"cveId": cve_id})
        route.side_effect = [
            httpx.Response(429, text="too many requests"),
            httpx.Response(
                200, content=raw, headers={"Content-Type": "application/json"}
            ),
        ]

        async with NVDClient() as client:
            cve = await client.get_cve(cve_id)

        assert route.call_count == 2
        assert cve is not None


@pytest.mark.asyncio
async def test_get_cve_returns_none_on_404() -> None:
    from libs.common.clients.nvd import NVDClient

    cve_id = "CVE-9999-0000"

    async with respx.mock() as router:
        route = router.get(NVD_URL, params={"cveId": cve_id}).respond(
            404, text="not found"
        )

        async with NVDClient() as client:
            cve = await client.get_cve(cve_id)

        assert cve is None
        # 404 must not be retried
        assert route.call_count == 1


@pytest.mark.asyncio
async def test_get_cve_returns_none_on_zero_total_results() -> None:
    """For a missing CVE NVD returns 200 with totalResults=0 — that is also None."""
    from libs.common.clients.nvd import NVDClient

    cve_id = "CVE-2099-1234"
    empty_payload = json.dumps(
        {
            "resultsPerPage": 0,
            "startIndex": 0,
            "totalResults": 0,
            "vulnerabilities": [],
        }
    )

    async with respx.mock() as router:
        route = router.get(NVD_URL, params={"cveId": cve_id}).respond(
            200, content=empty_payload, headers={"Content-Type": "application/json"}
        )

        async with NVDClient() as client:
            cve = await client.get_cve(cve_id)

        assert route.called
        assert cve is None


# ---------------------------------------------------------------------------
# Context manager / lifecycle
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_context_manager_closes_http_client() -> None:
    from libs.common.clients.nvd import NVDClient

    async with NVDClient() as client:
        assert client._client.is_closed is False  # type: ignore[attr-defined]
        inner = client._client  # type: ignore[attr-defined]

    assert inner.is_closed is True


@pytest.mark.asyncio
async def test_explicit_http_client_is_not_closed_by_client() -> None:
    """If httpx.AsyncClient is provided externally — the client does not close it."""
    from libs.common.clients.nvd import NVDClient

    external = httpx.AsyncClient()
    try:
        client = NVDClient(http_client=external)
        await client.close()
        assert external.is_closed is False
    finally:
        await external.aclose()
