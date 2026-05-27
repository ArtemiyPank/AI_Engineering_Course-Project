"""Unit tests for the OSV client and Pydantic schemas (libs.common.clients.osv / libs.common.schemas.osv).

We use respx to mock httpx calls: no real network is needed in these tests.
"""
from __future__ import annotations

import io
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
import respx

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures"


# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------
def test_osv_vulnerability_parses_minimal_payload() -> None:
    """Minimal valid OSV: id + modified."""
    from libs.common.schemas.osv import OsvVulnerability

    payload = '{"id": "GHSA-min-0001", "modified": "2024-05-01T10:00:00Z"}'
    vuln = OsvVulnerability.model_validate_json(payload)
    assert vuln.id == "GHSA-min-0001"
    assert vuln.modified == datetime(2024, 5, 1, 10, 0, 0, tzinfo=UTC)
    # Default-valued fields
    assert vuln.aliases == []
    assert vuln.severity == []
    assert vuln.affected == []
    assert vuln.references == []
    assert vuln.published is None
    assert vuln.withdrawn is None


def test_osv_vulnerability_parses_full_fixture() -> None:
    """Full OSV payload: all fields parse correctly."""
    from libs.common.schemas.osv import OsvVulnerability

    raw = (FIXTURE_DIR / "osv_sample.json").read_text(encoding="utf-8")
    vuln = OsvVulnerability.model_validate_json(raw)

    assert vuln.id == "GHSA-j3vx-cx2r-pvg8"
    assert vuln.aliases == ["CVE-2024-12345"]
    assert vuln.related == ["CGA-xxxx-yyyy-zzzz"]
    assert vuln.summary is not None and "fake-package" in vuln.summary
    assert vuln.details is not None
    assert vuln.published == datetime(2024, 3, 14, 12, 0, 0, tzinfo=UTC)
    assert vuln.modified == datetime(2024, 4, 1, 8, 30, 0, tzinfo=UTC)
    assert vuln.withdrawn is None
    # severity
    assert len(vuln.severity) == 2
    assert vuln.severity[0].type == "CVSS_V3"
    assert vuln.severity[1].type == "CVSS_V4"
    # affected
    assert len(vuln.affected) == 1
    aff = vuln.affected[0]
    assert aff.package.ecosystem == "PyPI"
    assert aff.package.name == "fake-package"
    assert aff.package.purl == "pkg:pypi/fake-package"
    assert len(aff.ranges) == 1
    assert aff.ranges[0].type == "ECOSYSTEM"
    assert aff.ranges[0].events == [{"introduced": "0"}, {"fixed": "1.2.3"}]
    assert "1.0.0" in aff.versions
    assert aff.database_specific is not None
    # references
    assert len(vuln.references) == 2
    assert vuln.references[0].type == "ADVISORY"
    # top-level database_specific
    assert vuln.database_specific is not None
    assert vuln.database_specific["severity"] == "CRITICAL"


def test_primary_cvss_returns_first_cvss_vector() -> None:
    from libs.common.schemas.osv import OsvVulnerability

    raw = (FIXTURE_DIR / "osv_sample.json").read_text(encoding="utf-8")
    vuln = OsvVulnerability.model_validate_json(raw)
    assert vuln.primary_cvss == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_primary_cvss_returns_none_for_only_non_cvss_severity() -> None:
    from libs.common.schemas.osv import OsvVulnerability

    payload = {
        "id": "GHSA-nocvss-0001",
        "modified": "2024-05-01T10:00:00Z",
        "severity": [
            {"type": "GHSA", "score": "HIGH"},
        ],
    }
    vuln = OsvVulnerability.model_validate_json(json.dumps(payload))
    assert vuln.primary_cvss is None


def test_primary_cvss_is_none_when_no_severity() -> None:
    from libs.common.schemas.osv import OsvVulnerability

    vuln = OsvVulnerability.model_validate_json(
        '{"id": "GHSA-x", "modified": "2024-05-01T10:00:00Z"}'
    )
    assert vuln.primary_cvss is None


def test_osv_vulnerability_allows_extra_fields() -> None:
    """The OSV format evolves — extra fields must not break parsing."""
    from libs.common.schemas.osv import OsvVulnerability

    payload = {
        "id": "GHSA-extra-0001",
        "modified": "2024-05-01T10:00:00Z",
        "this_is_a_new_osv_field_2026": {"foo": "bar"},
        "another_unknown": [1, 2, 3],
    }
    vuln = OsvVulnerability.model_validate_json(json.dumps(payload))
    assert vuln.id == "GHSA-extra-0001"


# ---------------------------------------------------------------------------
# OSVClient — fetch by id
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_get_vuln_returns_parsed_object() -> None:
    from libs.common.clients.osv import OSVClient

    raw = (FIXTURE_DIR / "osv_sample.json").read_text(encoding="utf-8")
    vuln_id = "GHSA-j3vx-cx2r-pvg8"

    async with respx.mock(assert_all_called=True) as router:
        route = router.get(f"https://api.osv.dev/v1/vulns/{vuln_id}").respond(
            200, content=raw, headers={"Content-Type": "application/json"}
        )
        async with OSVClient() as client:
            vuln = await client.get_vuln(vuln_id)

        assert route.called
        assert vuln.id == vuln_id
        assert vuln.aliases == ["CVE-2024-12345"]


@pytest.mark.asyncio
async def test_get_vuln_retries_on_5xx_then_succeeds() -> None:
    """503 -> 503 -> 200: tenacity must retry at least twice."""
    from libs.common.clients.osv import OSVClient

    raw = (FIXTURE_DIR / "osv_sample.json").read_text(encoding="utf-8")
    vuln_id = "GHSA-j3vx-cx2r-pvg8"

    async with respx.mock() as router:
        route = router.get(f"https://api.osv.dev/v1/vulns/{vuln_id}")
        route.side_effect = [
            httpx.Response(503, text="service unavailable"),
            httpx.Response(503, text="service unavailable"),
            httpx.Response(
                200, content=raw, headers={"Content-Type": "application/json"}
            ),
        ]

        async with OSVClient() as client:
            vuln = await client.get_vuln(vuln_id)

        assert route.call_count == 3
        assert vuln.id == vuln_id


@pytest.mark.asyncio
async def test_get_vuln_raises_on_404_without_retry() -> None:
    from libs.common.clients.osv import OSVClient

    vuln_id = "GHSA-does-not-exist"

    async with respx.mock() as router:
        route = router.get(f"https://api.osv.dev/v1/vulns/{vuln_id}").respond(
            404, text="not found"
        )

        async with OSVClient() as client:
            with pytest.raises(httpx.HTTPStatusError):
                await client.get_vuln(vuln_id)

        # 404 must not be retried
        assert route.call_count == 1


# ---------------------------------------------------------------------------
# OSVClient — stream_ecosystem (zip download and iteration)
# ---------------------------------------------------------------------------
def _build_ecosystem_zip(records: list[dict]) -> bytes:
    """Build an in-memory zip with OSV JSON files (one per record)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rec in records:
            zf.writestr(f"{rec['id']}.json", json.dumps(rec))
    return buf.getvalue()


@pytest.mark.asyncio
async def test_stream_ecosystem_yields_each_vulnerability() -> None:
    from libs.common.clients.osv import OSVClient

    records = [
        {"id": "GHSA-aaaa-bbbb-0001", "modified": "2024-05-01T10:00:00Z"},
        {"id": "GHSA-aaaa-bbbb-0002", "modified": "2024-05-02T10:00:00Z"},
        {
            "id": "GHSA-aaaa-bbbb-0003",
            "modified": "2024-05-03T10:00:00Z",
            "aliases": ["CVE-2024-99999"],
        },
    ]
    zip_bytes = _build_ecosystem_zip(records)

    async with respx.mock() as router:
        route = router.get(
            "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
        ).respond(
            200,
            content=zip_bytes,
            headers={"Content-Type": "application/zip"},
        )

        ids: list[str] = []
        async with OSVClient() as client:
            async for vuln in client.stream_ecosystem("PyPI"):
                ids.append(vuln.id)

        assert route.called
        assert ids == [
            "GHSA-aaaa-bbbb-0001",
            "GHSA-aaaa-bbbb-0002",
            "GHSA-aaaa-bbbb-0003",
        ]


@pytest.mark.asyncio
async def test_stream_ecosystem_skips_non_json_entries() -> None:
    """Auxiliary files (e.g. README) can appear in the zip — we ignore them."""
    from libs.common.clients.osv import OSVClient

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("README.txt", "not a vulnerability file")
        zf.writestr(
            "GHSA-only-one.json",
            json.dumps({"id": "GHSA-only-one", "modified": "2024-05-01T10:00:00Z"}),
        )
    zip_bytes = buf.getvalue()

    async with respx.mock() as router:
        router.get(
            "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
        ).respond(200, content=zip_bytes)

        async with OSVClient() as client:
            ids = [v.id async for v in client.stream_ecosystem("PyPI")]

        assert ids == ["GHSA-only-one"]


# ---------------------------------------------------------------------------
# Context manager
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_context_manager_closes_http_client() -> None:
    from libs.common.clients.osv import OSVClient

    async with OSVClient() as client:
        assert client._client.is_closed is False  # type: ignore[attr-defined]
        inner = client._client  # type: ignore[attr-defined]

    assert inner.is_closed is True


@pytest.mark.asyncio
async def test_explicit_http_client_is_not_closed_by_client() -> None:
    """If httpx.AsyncClient is provided externally — the client does not close it."""
    from libs.common.clients.osv import OSVClient

    external = httpx.AsyncClient()
    try:
        client = OSVClient(http_client=external)
        await client.close()
        assert external.is_closed is False
    finally:
        await external.aclose()
