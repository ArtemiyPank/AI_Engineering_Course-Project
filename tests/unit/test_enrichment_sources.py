"""Unit tests for the source registry of the enrichment package.

Style: each Source is mocked with a mocked client (``AsyncMock``).
Goal — verify the identifier choice and the shape of ``SourceResult``.
"""
from __future__ import annotations

from datetime import date
from unittest.mock import AsyncMock

import pytest

from libs.common.enrichment.sources import (
    EnrichmentContext,
    ExploitDbSource,
    GhsaSource,
    KevSource,
    NvdSource,
    SourceClients,
    register_default_sources,
)


# ---------------------------------------------------------------------------
# EnrichmentContext helpers.
# ---------------------------------------------------------------------------
def test_context_first_cve_picks_cve_from_id() -> None:
    ctx = EnrichmentContext(vuln_id="CVE-2021-44228", aliases=["GHSA-jfh8-c2jp-5v3q"])
    assert ctx.first_cve() == "CVE-2021-44228"


def test_context_first_cve_picks_cve_from_aliases_when_id_is_ghsa() -> None:
    ctx = EnrichmentContext(
        vuln_id="GHSA-jfh8-c2jp-5v3q",
        aliases=["CVE-2021-44228"],
    )
    assert ctx.first_cve() == "CVE-2021-44228"


def test_context_first_cve_none_when_no_cve() -> None:
    ctx = EnrichmentContext(vuln_id="GHSA-jfh8-c2jp-5v3q", aliases=["OSV-foo"])
    assert ctx.first_cve() is None


def test_context_first_ghsa_picks_ghsa_from_id() -> None:
    ctx = EnrichmentContext(vuln_id="GHSA-jfh8-c2jp-5v3q", aliases=["CVE-2021-44228"])
    assert ctx.first_ghsa() == "GHSA-jfh8-c2jp-5v3q"


def test_context_first_ghsa_picks_ghsa_from_aliases() -> None:
    ctx = EnrichmentContext(vuln_id="CVE-2021-44228", aliases=["GHSA-jfh8-c2jp-5v3q"])
    assert ctx.first_ghsa() == "GHSA-jfh8-c2jp-5v3q"


def test_context_first_ghsa_none_when_no_ghsa() -> None:
    ctx = EnrichmentContext(vuln_id="CVE-2021-44228", aliases=[])
    assert ctx.first_ghsa() is None


# ---------------------------------------------------------------------------
# NvdSource.
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_nvd_source_fetches_by_cve_in_id() -> None:
    from libs.common.schemas.nvd import (
        NvdCveItem,
        NvdCvssData,
        NvdCvssMetric,
        NvdCvssMetrics,
    )

    cve = NvdCveItem(
        id="CVE-2021-44228",
        published="2021-12-10T00:00:00Z",
        lastModified="2021-12-11T00:00:00Z",
        descriptions=[],
        metrics=NvdCvssMetrics(
            cvssMetricV31=[
                NvdCvssMetric(
                    cvssData=NvdCvssData(
                        version="3.1",
                        vectorString="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        baseScore=10.0,
                        baseSeverity="CRITICAL",
                    )
                )
            ]
        ),
    )

    client = AsyncMock()
    client.get_cve = AsyncMock(return_value=cve)

    source = NvdSource(client)
    result = await source.fetch(
        EnrichmentContext(vuln_id="CVE-2021-44228", aliases=[]),
    )

    assert result is not None
    assert result.source == "nvd"
    client.get_cve.assert_awaited_once_with("CVE-2021-44228")
    assert result.cvss is not None
    assert result.cvss[0].version == "3.1"
    assert result.cvss[0].base_score == 10.0
    assert result.cvss[0].base_severity == "CRITICAL"
    assert result.cvss[0].source == "nvd"


@pytest.mark.asyncio
async def test_nvd_source_uses_cve_from_aliases() -> None:
    from libs.common.schemas.nvd import NvdCveItem, NvdCvssMetrics

    cve = NvdCveItem(
        id="CVE-2024-1234",
        published="2024-01-01T00:00:00Z",
        lastModified="2024-01-02T00:00:00Z",
        descriptions=[],
        metrics=NvdCvssMetrics(),
    )
    client = AsyncMock()
    client.get_cve = AsyncMock(return_value=cve)

    source = NvdSource(client)
    result = await source.fetch(
        EnrichmentContext(
            vuln_id="GHSA-xxxx-yyyy-zzzz",
            aliases=["CVE-2024-1234"],
        )
    )

    assert result is not None
    client.get_cve.assert_awaited_once_with("CVE-2024-1234")
    # No CVSS metrics -> cvss stays None.
    assert result.cvss is None


@pytest.mark.asyncio
async def test_nvd_source_returns_none_when_no_cve_id() -> None:
    client = AsyncMock()
    client.get_cve = AsyncMock()

    source = NvdSource(client)
    result = await source.fetch(
        EnrichmentContext(vuln_id="GHSA-aaaa-bbbb-cccc", aliases=[]),
    )

    assert result is None
    client.get_cve.assert_not_awaited()


@pytest.mark.asyncio
async def test_nvd_source_returns_none_when_client_returns_none() -> None:
    client = AsyncMock()
    client.get_cve = AsyncMock(return_value=None)

    source = NvdSource(client)
    result = await source.fetch(
        EnrichmentContext(vuln_id="CVE-9999-0001", aliases=[]),
    )

    assert result is None
    client.get_cve.assert_awaited_once()


# ---------------------------------------------------------------------------
# GhsaSource.
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_ghsa_source_fetches_by_ghsa_id() -> None:
    from libs.common.schemas.ghsa import GhsaAdvisory, GhsaCvss

    advisory = GhsaAdvisory(
        ghsaId="GHSA-jfh8-c2jp-5v3q",
        summary="Log4Shell",
        severity="CRITICAL",
        cvss=GhsaCvss(
            score=10.0,
            vectorString="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ),
    )

    client = AsyncMock()
    client.get_advisory = AsyncMock(return_value=advisory)

    source = GhsaSource(client)
    result = await source.fetch(
        EnrichmentContext(vuln_id="GHSA-jfh8-c2jp-5v3q", aliases=[]),
    )

    assert result is not None
    assert result.source == "ghsa"
    client.get_advisory.assert_awaited_once_with("GHSA-jfh8-c2jp-5v3q")
    assert result.cvss is not None
    # Version is extracted from vectorString.
    assert result.cvss[0].version == "3.1"
    assert result.cvss[0].base_score == 10.0
    assert result.cvss[0].source == "ghsa"


@pytest.mark.asyncio
async def test_ghsa_source_returns_none_without_ghsa_id() -> None:
    client = AsyncMock()
    client.get_advisory = AsyncMock()
    source = GhsaSource(client)

    result = await source.fetch(
        EnrichmentContext(vuln_id="CVE-2021-44228", aliases=[]),
    )

    assert result is None
    client.get_advisory.assert_not_awaited()


@pytest.mark.asyncio
async def test_ghsa_source_uses_ghsa_from_aliases_when_id_is_cve() -> None:
    from libs.common.schemas.ghsa import GhsaAdvisory

    advisory = GhsaAdvisory(ghsaId="GHSA-jfh8-c2jp-5v3q")
    client = AsyncMock()
    client.get_advisory = AsyncMock(return_value=advisory)
    source = GhsaSource(client)

    result = await source.fetch(
        EnrichmentContext(
            vuln_id="CVE-2021-44228",
            aliases=["GHSA-jfh8-c2jp-5v3q"],
        )
    )

    assert result is not None
    client.get_advisory.assert_awaited_once_with("GHSA-jfh8-c2jp-5v3q")


# ---------------------------------------------------------------------------
# KevSource.
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_kev_source_fetches_cve_and_returns_kev_data() -> None:
    from libs.common.schemas.kev import KevEntry

    entry = KevEntry(
        cveID="CVE-2021-44228",
        vendorProject="Apache",
        product="Log4j2",
        vulnerabilityName="Log4Shell",
        dateAdded=date(2021, 12, 10),
        dueDate=date(2021, 12, 24),
        knownRansomwareCampaignUse="Known",
        notes="seen in the wild",
    )
    client = AsyncMock()
    client.lookup = AsyncMock(return_value=entry)
    source = KevSource(client)

    result = await source.fetch(
        EnrichmentContext(vuln_id="CVE-2021-44228", aliases=[]),
    )

    assert result is not None
    client.lookup.assert_awaited_once_with("CVE-2021-44228")
    assert result.source == "kev"
    assert result.kev is not None
    assert result.kev.vendor_project == "Apache"
    assert result.kev.product == "Log4j2"
    assert result.kev.ransomware_use is True
    assert result.kev.date_added == date(2021, 12, 10)


@pytest.mark.asyncio
async def test_kev_source_returns_none_when_only_ghsa_id() -> None:
    client = AsyncMock()
    client.lookup = AsyncMock()
    source = KevSource(client)

    result = await source.fetch(
        EnrichmentContext(vuln_id="GHSA-jfh8-c2jp-5v3q", aliases=[]),
    )

    assert result is None
    client.lookup.assert_not_awaited()


@pytest.mark.asyncio
async def test_kev_source_returns_none_when_client_returns_none() -> None:
    client = AsyncMock()
    client.lookup = AsyncMock(return_value=None)
    source = KevSource(client)

    result = await source.fetch(
        EnrichmentContext(vuln_id="CVE-9999-0001", aliases=[]),
    )

    assert result is None


# ---------------------------------------------------------------------------
# ExploitDbSource.
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_exploitdb_source_converts_entries_to_exploit_data() -> None:
    from libs.common.schemas.exploitdb import ExploitEntry

    entries = [
        ExploitEntry(
            id=50592,
            description="Log4Shell exploit PoC",
            date_published=date(2021, 12, 14),
            author="kozmer",
            type="remote",
            platform="java",
            verified=True,
            codes=["CVE-2021-44228"],
            source_url="https://www.exploit-db.com/exploits/50592",
        )
    ]
    client = AsyncMock()
    client.lookup = AsyncMock(return_value=entries)
    source = ExploitDbSource(client)

    result = await source.fetch(
        EnrichmentContext(vuln_id="CVE-2021-44228", aliases=[]),
    )

    assert result is not None
    client.lookup.assert_awaited_once_with("CVE-2021-44228")
    assert result.source == "exploitdb"
    assert result.exploits is not None
    assert len(result.exploits) == 1
    assert result.exploits[0].edb_id == 50592
    assert result.exploits[0].verified is True
    assert result.exploits[0].date_published == "2021-12-14"
    # raw contains a list of serialized entries.
    assert "exploits" in result.raw
    assert isinstance(result.raw["exploits"], list)


@pytest.mark.asyncio
async def test_exploitdb_source_returns_none_when_no_cve() -> None:
    client = AsyncMock()
    client.lookup = AsyncMock()
    source = ExploitDbSource(client)

    result = await source.fetch(
        EnrichmentContext(vuln_id="GHSA-xxxx-yyyy-zzzz", aliases=[]),
    )

    assert result is None
    client.lookup.assert_not_awaited()


@pytest.mark.asyncio
async def test_exploitdb_source_returns_none_when_no_exploits() -> None:
    client = AsyncMock()
    client.lookup = AsyncMock(return_value=[])
    source = ExploitDbSource(client)

    result = await source.fetch(
        EnrichmentContext(vuln_id="CVE-2021-44228", aliases=[]),
    )

    assert result is None
    client.lookup.assert_awaited_once()


# ---------------------------------------------------------------------------
# register_default_sources.
# ---------------------------------------------------------------------------
def test_register_default_sources_with_all_clients() -> None:
    nvd = AsyncMock()
    ghsa = AsyncMock()
    kev = AsyncMock()
    exploitdb = AsyncMock()

    sources = register_default_sources(
        SourceClients(nvd=nvd, ghsa=ghsa, kev=kev, exploitdb=exploitdb)
    )
    names = [s.name for s in sources]
    assert names == ["nvd", "ghsa", "kev", "exploitdb"]


def test_register_default_sources_skips_ghsa_when_no_client() -> None:
    nvd = AsyncMock()
    kev = AsyncMock()
    exploitdb = AsyncMock()

    sources = register_default_sources(
        SourceClients(nvd=nvd, ghsa=None, kev=kev, exploitdb=exploitdb)
    )
    names = [s.name for s in sources]
    assert "ghsa" not in names
    assert set(names) == {"nvd", "kev", "exploitdb"}


def test_register_default_sources_empty_when_no_clients() -> None:
    sources = register_default_sources(SourceClients())
    assert sources == []
