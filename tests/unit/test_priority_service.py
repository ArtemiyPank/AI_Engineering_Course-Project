"""Unit tests for the priority service: build_context + score_vulnerability.

The session is fully mocked — no real DB. Goal — check:

* :func:`build_context` assembles :class:`PriorityContext` from ORM objects
  ``Vulnerability`` / ``CvssScore`` / ``KevFlag`` / ``VulnerabilitySource``.
* a missing vulnerability -> :class:`PriorityVulnNotFoundError`.
* :func:`score_vulnerability` invokes provider.score and performs a single
  upsert into ``priority_scores``.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from libs.common.priority import (
    PriorityContext,
    PriorityResult,
)
from libs.common.priority.service import (
    PriorityVulnNotFoundError,
    build_context,
    score_vulnerability,
)


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------
def _make_vuln(
    vuln_id: str,
    *,
    aliases: list[str] | None = None,
    summary: str | None = None,
    modified_at: datetime | None = None,
    published_at: datetime | None = None,
    raw: dict | None = None,
):
    return SimpleNamespace(
        id=vuln_id,
        aliases=aliases or [],
        summary=summary,
        modified_at=modified_at or datetime(2026, 1, 1, tzinfo=UTC),
        published_at=published_at,
        raw=raw or {"id": vuln_id},
    )


def _make_cvss(version: str, base_score: float, base_severity: str | None = None, vector: str = "vec"):
    return SimpleNamespace(
        version=version,
        base_score=base_score,
        base_severity=base_severity,
        vector=vector,
    )


def _make_kev(date_added: date, due_date: date | None = None, ransomware_use: bool = False):
    return SimpleNamespace(
        date_added=date_added,
        due_date=due_date,
        ransomware_use=ransomware_use,
    )


def _make_source(source: str, raw: dict):
    return SimpleNamespace(source=source, raw=raw)


@dataclass(slots=True)
class _ExecResult:
    """Mimics the result of session.execute (for scalars().all() / scalar_one_or_none())."""

    rows: list | None = None
    single: object | None = None

    def scalars(self):
        return _ScalarsProxy(self.rows or [])

    def scalar_one_or_none(self):
        return self.single


@dataclass(slots=True)
class _ScalarsProxy:
    rows: list

    def all(self) -> list:
        return list(self.rows)


class _StubSession:
    """Minimal async mock of ``AsyncSession`` for the priority service.

    Supports ``get`` (for Vulnerability) and a series of ``execute`` calls.
    Each ``execute`` returns the next pre-prepared result.
    """

    def __init__(
        self,
        vuln,
        execute_results: list,
    ) -> None:
        self.vuln = vuln
        self._results = list(execute_results)
        self.get = AsyncMock(return_value=vuln)
        self.execute = AsyncMock(side_effect=self._next_execute)
        self.commit = AsyncMock()

    async def _next_execute(self, *_args, **_kwargs):
        if not self._results:
            return _ExecResult()
        return self._results.pop(0)


# ---------------------------------------------------------------------------
# build_context: happy path.
# ---------------------------------------------------------------------------
async def test_build_context_loads_all_aggregates() -> None:
    vuln = _make_vuln(
        "CVE-2026-1001",
        aliases=["GHSA-aaaa-bbbb-cccc"],
        summary="some bug",
        modified_at=datetime(2026, 5, 1, tzinfo=UTC),
        published_at=datetime(2026, 4, 1, tzinfo=UTC),
        raw={"id": "CVE-2026-1001"},
    )
    cvss_rows = [_make_cvss("3.1", 7.5, "HIGH"), _make_cvss("4.0", 9.3, "CRITICAL")]
    kev_row = _make_kev(date(2026, 1, 10), ransomware_use=True)
    exploitdb_row = _make_source(
        "exploitdb",
        raw={"exploits": [{"id": 51234}, {"id": 51235}, {"id": 51236}]},
    )

    session = _StubSession(
        vuln,
        execute_results=[
            _ExecResult(rows=cvss_rows),
            _ExecResult(single=kev_row),
            _ExecResult(single=exploitdb_row),
        ],
    )

    ctx = await build_context(session, "CVE-2026-1001")

    assert isinstance(ctx, PriorityContext)
    assert ctx.vuln_id == "CVE-2026-1001"
    assert ctx.aliases == ["GHSA-aaaa-bbbb-cccc"]
    assert ctx.summary == "some bug"
    assert ctx.modified_at == datetime(2026, 5, 1, tzinfo=UTC)
    assert ctx.published_at == datetime(2026, 4, 1, tzinfo=UTC)
    assert len(ctx.cvss_scores) == 2
    versions = {c.version for c in ctx.cvss_scores}
    assert versions == {"3.1", "4.0"}
    assert ctx.kev is not None
    assert ctx.kev.date_added == date(2026, 1, 10)
    assert ctx.kev.ransomware_use is True
    assert ctx.exploit_count == 3
    assert ctx.has_public_poc is True  # exploit_count>0 => True


async def test_build_context_without_kev_or_exploits() -> None:
    vuln = _make_vuln("CVE-2026-1002")
    session = _StubSession(
        vuln,
        execute_results=[
            _ExecResult(rows=[]),
            _ExecResult(single=None),
            _ExecResult(single=None),
        ],
    )

    ctx = await build_context(session, "CVE-2026-1002")
    assert ctx.cvss_scores == []
    assert ctx.kev is None
    assert ctx.exploit_count == 0
    assert ctx.has_public_poc is False


async def test_build_context_detects_poc_from_osv_references() -> None:
    """If raw.references has a github poc link — has_public_poc=True even without exploitdb."""
    vuln = _make_vuln(
        "CVE-2026-1003",
        raw={
            "id": "CVE-2026-1003",
            "references": [
                {"type": "WEB", "url": "https://example.com/foo"},
                {"type": "WEB", "url": "https://github.com/user/repo/poc"},
            ],
        },
    )
    session = _StubSession(
        vuln,
        execute_results=[
            _ExecResult(rows=[]),
            _ExecResult(single=None),
            _ExecResult(single=None),
        ],
    )

    ctx = await build_context(session, "CVE-2026-1003")
    assert ctx.exploit_count == 0
    assert ctx.has_public_poc is True


async def test_build_context_detects_poc_from_exploit_url() -> None:
    vuln = _make_vuln(
        "CVE-2026-1004",
        raw={
            "id": "CVE-2026-1004",
            "references": [
                {"type": "WEB", "url": "https://attacker.example/full-exploit.html"},
            ],
        },
    )
    session = _StubSession(
        vuln,
        execute_results=[
            _ExecResult(rows=[]),
            _ExecResult(single=None),
            _ExecResult(single=None),
        ],
    )
    ctx = await build_context(session, "CVE-2026-1004")
    assert ctx.has_public_poc is True


# ---------------------------------------------------------------------------
# build_context: vuln not found.
# ---------------------------------------------------------------------------
async def test_build_context_raises_for_missing_vuln() -> None:
    session = _StubSession(vuln=None, execute_results=[])

    with pytest.raises(PriorityVulnNotFoundError):
        await build_context(session, "CVE-does-not-exist")


# ---------------------------------------------------------------------------
# score_vulnerability: provider score + upsert.
# ---------------------------------------------------------------------------
async def test_score_vulnerability_invokes_provider_and_upserts() -> None:
    vuln = _make_vuln("CVE-2026-1010", modified_at=datetime(2024, 1, 1, tzinfo=UTC))
    cvss_rows = [_make_cvss("3.1", 7.5)]
    session = _StubSession(
        vuln,
        execute_results=[
            _ExecResult(rows=cvss_rows),
            _ExecResult(single=None),
            _ExecResult(single=None),
            # 4th execute — upsert priority_scores
            _ExecResult(),
        ],
    )

    expected = PriorityResult(score=7.5, factors={"base_cvss": 7.5}, reasoning="ok")
    provider = MagicMock()
    provider.name = "rule"
    provider.score = AsyncMock(return_value=expected)

    result = await score_vulnerability(session, "CVE-2026-1010", provider)

    assert result is expected
    provider.score.assert_awaited_once()
    # build_context -> 3 execute (cvss/kev/exploitdb) + upsert -> 4 total.
    assert session.execute.await_count == 4
    session.commit.assert_awaited_once()


async def test_score_vulnerability_propagates_not_found() -> None:
    session = _StubSession(vuln=None, execute_results=[])
    provider = MagicMock()
    provider.name = "rule"
    provider.score = AsyncMock()

    with pytest.raises(PriorityVulnNotFoundError):
        await score_vulnerability(session, "CVE-missing", provider)

    provider.score.assert_not_awaited()
