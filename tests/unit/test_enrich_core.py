"""Unit tests for the ``enrich_vulnerability`` core logic.

Sessions and sources are mocked — no real HTTP/DB calls.
Goal: check branches (success / skipped / failed), the stats counters,
and behavior when the vuln is missing.
"""
from __future__ import annotations

from datetime import date
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from libs.common.enrichment import (
    CvssData,
    EnrichmentStats,
    InvalidVulnIdError,
    KevData,
    SourceResult,
    enrich_vulnerability,
)


def _make_session(vuln_obj) -> MagicMock:
    """MagicMock session: ``session.get`` returns ``vuln_obj``,
    ``execute`` — AsyncMock, ``commit`` — AsyncMock."""
    session = MagicMock()
    session.get = AsyncMock(return_value=vuln_obj)
    session.execute = AsyncMock()
    session.commit = AsyncMock()
    return session


def _make_vuln(vuln_id: str, aliases: list[str] | None = None):
    """Object that mimics ``Vulnerability`` (only id and aliases are needed)."""
    return SimpleNamespace(id=vuln_id, aliases=aliases or [])


def _make_source(name: str, fetch_result):
    """Factory of a mocked Source. ``fetch_result`` may be an exception, None, or a SourceResult."""
    src = MagicMock()
    src.name = name
    if isinstance(fetch_result, BaseException):
        src.fetch = AsyncMock(side_effect=fetch_result)
    else:
        src.fetch = AsyncMock(return_value=fetch_result)
    return src


# ---------------------------------------------------------------------------
# Happy paths and counters.
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_enrich_returns_stats_with_mixed_outcomes() -> None:
    """source_a returns a SourceResult, source_b — None, source_c — raises."""
    vuln = _make_vuln("CVE-2021-44228", aliases=["GHSA-jfh8-c2jp-5v3q"])
    session = _make_session(vuln)

    source_a = _make_source(
        "nvd",
        SourceResult(source="nvd", raw={"id": "CVE-2021-44228"}),
    )
    source_b = _make_source("kev", None)
    source_c = _make_source("ghsa", RuntimeError("boom"))

    stats = await enrich_vulnerability(
        session, "CVE-2021-44228", [source_a, source_b, source_c]
    )

    assert isinstance(stats, EnrichmentStats)
    assert stats.sources_fetched == 1
    assert stats.sources_skipped == 1
    assert stats.sources_failed == 1
    # source_a has no cvss/kev -> zeros.
    assert stats.cvss_records_written == 0
    assert stats.kev_records_written == 0

    # Every source.fetch is called exactly once.
    source_a.fetch.assert_awaited_once()
    source_b.fetch.assert_awaited_once()
    source_c.fetch.assert_awaited_once()

    # One upsert in vulnerability_sources (only for the successful source_a).
    assert session.execute.await_count == 1
    session.commit.assert_awaited_once()


@pytest.mark.asyncio
async def test_enrich_writes_cvss_records_for_each_version() -> None:
    """CvssData for versions 3.1 + 4.0 -> cvss_records_written == 2."""
    vuln = _make_vuln("CVE-2021-44228")
    session = _make_session(vuln)

    result = SourceResult(
        source="nvd",
        raw={"id": "CVE-2021-44228"},
        cvss=[
            CvssData(
                version="3.1",
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                base_score=10.0,
                base_severity="CRITICAL",
                source="nvd",
            ),
            CvssData(
                version="4.0",
                vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                base_score=9.3,
                base_severity="CRITICAL",
                source="nvd",
            ),
        ],
    )
    source = _make_source("nvd", result)

    stats = await enrich_vulnerability(session, "CVE-2021-44228", [source])

    assert stats.sources_fetched == 1
    assert stats.cvss_records_written == 2
    assert stats.kev_records_written == 0
    # 1 upsert in vulnerability_sources + 2 in cvss_scores = 3 execute calls.
    assert session.execute.await_count == 3


@pytest.mark.asyncio
async def test_enrich_writes_kev_flag_record() -> None:
    """KevData -> kev_records_written == 1."""
    vuln = _make_vuln("CVE-2021-44228")
    session = _make_session(vuln)

    result = SourceResult(
        source="kev",
        raw={"cveID": "CVE-2021-44228"},
        kev=KevData(
            date_added=date(2021, 12, 10),
            vendor_project="Apache",
            product="Log4j2",
            ransomware_use=True,
        ),
    )
    source = _make_source("kev", result)

    stats = await enrich_vulnerability(session, "CVE-2021-44228", [source])

    assert stats.sources_fetched == 1
    assert stats.kev_records_written == 1
    # 1 upsert source + 1 upsert kev = 2 execute calls.
    assert session.execute.await_count == 2


@pytest.mark.asyncio
async def test_enrich_passes_aliases_to_sources() -> None:
    """Source.fetch receives an EnrichmentContext with vuln_id + aliases."""
    vuln = _make_vuln("GHSA-jfh8-c2jp-5v3q", aliases=["CVE-2021-44228"])
    session = _make_session(vuln)

    source = _make_source("nvd", None)

    await enrich_vulnerability(session, "GHSA-jfh8-c2jp-5v3q", [source])

    source.fetch.assert_awaited_once()
    ctx_arg = source.fetch.await_args.args[0]
    assert ctx_arg.vuln_id == "GHSA-jfh8-c2jp-5v3q"
    assert ctx_arg.aliases == ["CVE-2021-44228"]


@pytest.mark.asyncio
async def test_enrich_handles_empty_sources_list() -> None:
    """Without sources -> all counters 0, commit is still called."""
    vuln = _make_vuln("CVE-2024-0001")
    session = _make_session(vuln)

    stats = await enrich_vulnerability(session, "CVE-2024-0001", [])

    assert stats.sources_fetched == 0
    assert stats.sources_skipped == 0
    assert stats.sources_failed == 0
    session.commit.assert_awaited_once()


# ---------------------------------------------------------------------------
# Error paths.
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_enrich_raises_for_unknown_vuln() -> None:
    """vuln_id not found in the DB -> InvalidVulnIdError, commit is not called."""
    session = _make_session(None)
    source = _make_source("nvd", None)

    with pytest.raises(InvalidVulnIdError):
        await enrich_vulnerability(session, "CVE-nonexistent", [source])

    source.fetch.assert_not_awaited()
    session.commit.assert_not_awaited()


# ---------------------------------------------------------------------------
# EnrichmentStats.
# ---------------------------------------------------------------------------
def test_enrichment_stats_as_dict() -> None:
    stats = EnrichmentStats(
        sources_fetched=2,
        sources_skipped=1,
        sources_failed=0,
        cvss_records_written=3,
        kev_records_written=1,
    )
    assert stats.as_dict() == {
        "sources_fetched": 2,
        "sources_skipped": 1,
        "sources_failed": 0,
        "cvss_records_written": 3,
        "kev_records_written": 1,
    }
