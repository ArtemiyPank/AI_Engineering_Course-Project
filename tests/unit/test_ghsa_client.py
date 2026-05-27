"""Unit tests for the GHSA client (GitHub Security Advisories via GraphQL).

We use respx to mock httpx calls. No real network is needed.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
import respx

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures"
GRAPHQL_URL = "https://api.github.com/graphql"


# ---------------------------------------------------------------------------
# Pydantic schemas / from_graphql
# ---------------------------------------------------------------------------
def test_ghsa_advisory_parses_full_fixture() -> None:
    """Full GraphQL payload: all fields parse correctly, .nodes are unwrapped."""
    from libs.common.schemas.ghsa import GhsaAdvisory

    raw = json.loads((FIXTURE_DIR / "ghsa_sample.json").read_text(encoding="utf-8"))
    advisory_raw = raw["data"]["securityAdvisory"]
    advisory = GhsaAdvisory.from_graphql(advisory_raw)

    assert advisory.ghsaId == "GHSA-jfh8-c2jp-5v3q"
    assert advisory.summary is not None and "Log4j" in advisory.summary
    assert advisory.description is not None and "JNDI" in advisory.description
    assert advisory.severity == "CRITICAL"
    assert advisory.publishedAt == datetime(2021, 12, 10, 0, 21, 45, tzinfo=UTC)
    assert advisory.updatedAt == datetime(2024, 3, 15, 12, 0, 0, tzinfo=UTC)
    assert advisory.withdrawnAt is None

    # CVSS
    assert advisory.cvss is not None
    assert advisory.cvss.score == 10.0
    assert advisory.cvss.vectorString == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"

    # cwes.nodes → cwes_nodes
    assert len(advisory.cwes_nodes) == 3
    assert advisory.cwes_nodes[0].cweId == "CWE-20"
    assert advisory.cwes_nodes[2].cweId == "CWE-502"

    # identifiers
    assert len(advisory.identifiers) == 2
    types = {ident.type for ident in advisory.identifiers}
    assert types == {"GHSA", "CVE"}

    # references
    assert len(advisory.references) == 3
    assert advisory.references[0].url.startswith("https://nvd.nist.gov/")

    # vulnerabilities.nodes → vulnerabilities_nodes
    assert len(advisory.vulnerabilities_nodes) == 3
    first = advisory.vulnerabilities_nodes[0]
    assert first.package.ecosystem == "MAVEN"
    assert first.package.name == "org.apache.logging.log4j:log4j-core"
    assert first.vulnerableVersionRange == ">= 2.0-beta9, < 2.3.1"
    assert first.firstPatchedVersion == {"identifier": "2.3.1"}


def test_ghsa_advisory_cve_id_property() -> None:
    """The cve_id property returns identifier.value where type=='CVE'."""
    from libs.common.schemas.ghsa import GhsaAdvisory

    raw = json.loads((FIXTURE_DIR / "ghsa_sample.json").read_text(encoding="utf-8"))
    advisory = GhsaAdvisory.from_graphql(raw["data"]["securityAdvisory"])
    assert advisory.cve_id == "CVE-2021-44228"


def test_ghsa_advisory_cve_id_is_none_when_no_cve_identifier() -> None:
    from libs.common.schemas.ghsa import GhsaAdvisory

    advisory = GhsaAdvisory.from_graphql(
        {
            "ghsaId": "GHSA-aaaa-bbbb-cccc",
            "identifiers": [
                {"type": "GHSA", "value": "GHSA-aaaa-bbbb-cccc"},
            ],
        }
    )
    assert advisory.cve_id is None


def test_ghsa_advisory_from_graphql_handles_missing_optional_blocks() -> None:
    """If cwes/vulnerabilities are absent — *_nodes are an empty list."""
    from libs.common.schemas.ghsa import GhsaAdvisory

    advisory = GhsaAdvisory.from_graphql(
        {
            "ghsaId": "GHSA-zzzz-zzzz-zzzz",
        }
    )
    assert advisory.ghsaId == "GHSA-zzzz-zzzz-zzzz"
    assert advisory.cwes_nodes == []
    assert advisory.vulnerabilities_nodes == []
    assert advisory.identifiers == []
    assert advisory.references == []
    assert advisory.cvss is None


def test_ghsa_advisory_allows_extra_fields() -> None:
    """The GraphQL schema evolves — extra fields must not break parsing."""
    from libs.common.schemas.ghsa import GhsaAdvisory

    advisory = GhsaAdvisory.from_graphql(
        {
            "ghsaId": "GHSA-extra-0001",
            "newCoolField2026": {"foo": "bar"},
        }
    )
    assert advisory.ghsaId == "GHSA-extra-0001"


# ---------------------------------------------------------------------------
# GHSAClient — constructor
# ---------------------------------------------------------------------------
def test_ghsa_client_requires_token() -> None:
    from libs.common.clients.ghsa import GHSAClient

    with pytest.raises(ValueError):
        GHSAClient(token=None)


def test_ghsa_client_constructs_with_token() -> None:
    from libs.common.clients.ghsa import GHSAClient

    client = GHSAClient(token="ghp_xxx")
    assert client is not None


# ---------------------------------------------------------------------------
# GHSAClient — get_advisory
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_get_advisory_returns_parsed_object() -> None:
    from libs.common.clients.ghsa import GHSAClient

    raw = (FIXTURE_DIR / "ghsa_sample.json").read_text(encoding="utf-8")

    async with respx.mock(assert_all_called=True) as router:
        route = router.post(GRAPHQL_URL).respond(
            200, content=raw, headers={"Content-Type": "application/json"}
        )
        async with GHSAClient(token="ghp_xxx") as client:
            advisory = await client.get_advisory("GHSA-jfh8-c2jp-5v3q")

        assert route.called
        assert advisory is not None
        assert advisory.ghsaId == "GHSA-jfh8-c2jp-5v3q"
        assert advisory.cve_id == "CVE-2021-44228"
        assert advisory.severity == "CRITICAL"


@pytest.mark.asyncio
async def test_get_advisory_sends_authorization_header() -> None:
    from libs.common.clients.ghsa import GHSAClient

    raw = (FIXTURE_DIR / "ghsa_sample.json").read_text(encoding="utf-8")

    async with respx.mock() as router:
        route = router.post(GRAPHQL_URL).respond(
            200, content=raw, headers={"Content-Type": "application/json"}
        )
        async with GHSAClient(token="ghp_secret_token") as client:
            await client.get_advisory("GHSA-jfh8-c2jp-5v3q")

        assert route.called
        sent_request = route.calls.last.request
        assert sent_request.headers.get("Authorization") == "Bearer ghp_secret_token"


@pytest.mark.asyncio
async def test_get_advisory_sends_json_body_with_query_and_variables() -> None:
    from libs.common.clients.ghsa import GHSAClient

    raw = (FIXTURE_DIR / "ghsa_sample.json").read_text(encoding="utf-8")
    ghsa_id = "GHSA-jfh8-c2jp-5v3q"

    async with respx.mock() as router:
        route = router.post(GRAPHQL_URL).respond(
            200, content=raw, headers={"Content-Type": "application/json"}
        )
        async with GHSAClient(token="ghp_xxx") as client:
            await client.get_advisory(ghsa_id)

        assert route.called
        sent_request = route.calls.last.request
        assert sent_request.headers.get("Content-Type", "").startswith("application/json")

        body = json.loads(sent_request.content.decode("utf-8"))
        assert "query" in body
        assert "securityAdvisory" in body["query"]
        assert body["variables"] == {"ghsaId": ghsa_id}


@pytest.mark.asyncio
async def test_get_advisory_returns_none_on_null_advisory() -> None:
    """When GitHub returns data.securityAdvisory == null — get_advisory returns None."""
    from libs.common.clients.ghsa import GHSAClient

    null_response = {"data": {"securityAdvisory": None}}

    async with respx.mock() as router:
        route = router.post(GRAPHQL_URL).respond(
            200,
            content=json.dumps(null_response),
            headers={"Content-Type": "application/json"},
        )
        async with GHSAClient(token="ghp_xxx") as client:
            result = await client.get_advisory("GHSA-does-not-exist")

        assert route.called
        assert result is None


@pytest.mark.asyncio
async def test_get_advisory_raises_on_graphql_errors() -> None:
    """If GraphQL returned HTTP 200 but with errors — we raise RuntimeError."""
    from libs.common.clients.ghsa import GHSAClient

    errors_response = {
        "data": None,
        "errors": [
            {
                "type": "RATE_LIMITED",
                "message": "API rate limit exceeded for user ID 12345",
            }
        ],
    }

    async with respx.mock() as router:
        router.post(GRAPHQL_URL).respond(
            200,
            content=json.dumps(errors_response),
            headers={"Content-Type": "application/json"},
        )
        async with GHSAClient(token="ghp_xxx") as client:
            with pytest.raises(RuntimeError, match="rate limit"):
                await client.get_advisory("GHSA-anything")


@pytest.mark.asyncio
async def test_get_advisory_retries_on_5xx_then_succeeds() -> None:
    """503 -> 503 -> 200: tenacity must make 3 attempts."""
    from libs.common.clients.ghsa import GHSAClient

    raw = (FIXTURE_DIR / "ghsa_sample.json").read_text(encoding="utf-8")

    async with respx.mock() as router:
        route = router.post(GRAPHQL_URL)
        route.side_effect = [
            httpx.Response(503, text="service unavailable"),
            httpx.Response(503, text="service unavailable"),
            httpx.Response(200, content=raw, headers={"Content-Type": "application/json"}),
        ]

        async with GHSAClient(token="ghp_xxx") as client:
            advisory = await client.get_advisory("GHSA-jfh8-c2jp-5v3q")

        assert route.call_count == 3
        assert advisory is not None
        assert advisory.ghsaId == "GHSA-jfh8-c2jp-5v3q"


@pytest.mark.asyncio
async def test_get_advisory_raises_on_4xx_without_retry() -> None:
    """4xx (for example, 401 Unauthorized) — no retry."""
    from libs.common.clients.ghsa import GHSAClient

    async with respx.mock() as router:
        route = router.post(GRAPHQL_URL).respond(401, text="bad credentials")

        async with GHSAClient(token="ghp_bad") as client:
            with pytest.raises(httpx.HTTPStatusError):
                await client.get_advisory("GHSA-anything")

        assert route.call_count == 1


# ---------------------------------------------------------------------------
# Context manager
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_context_manager_closes_http_client() -> None:
    from libs.common.clients.ghsa import GHSAClient

    async with GHSAClient(token="ghp_xxx") as client:
        assert client._client.is_closed is False  # type: ignore[attr-defined]
        inner = client._client  # type: ignore[attr-defined]

    assert inner.is_closed is True


@pytest.mark.asyncio
async def test_explicit_http_client_is_not_closed_by_client() -> None:
    """If httpx.AsyncClient is provided externally — the client does not close it."""
    from libs.common.clients.ghsa import GHSAClient

    external = httpx.AsyncClient()
    try:
        client = GHSAClient(token="ghp_xxx", http_client=external)
        await client.close()
        assert external.is_closed is False
    finally:
        await external.aclose()
