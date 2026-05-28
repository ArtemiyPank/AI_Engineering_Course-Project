"""Unit tests for :func:`libs.common.exposure.analyze.analyze_project`.

The session and TrivyRunner are fully mocked — no real subprocess/DB
calls. We check:

* that having ``workspace_path == None`` -> ValueError;
* that for each dependency we run insert + select id;
* that for a vulnerability missing from our DB a stub Vulnerability is
  created (vulns_unknown increments);
* that existing vs new ExposureFinding is told apart by RETURNING id;
* that ``project.last_scanned_at`` is updated.
"""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from libs.common.exposure.analyze import ExposureStats, analyze_project
from libs.common.schemas.trivy import TrivyReport

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "trivy_sample_report.json"


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------
def _make_runner(report: TrivyReport) -> MagicMock:
    runner = MagicMock()
    runner.scan_fs = AsyncMock(return_value=report)
    return runner


def _make_project(project_id: int = 1, workspace: str = "/tmp/ws"):
    proj = SimpleNamespace(
        id=project_id,
        name="demo",
        source_type="local",
        location=workspace,
        workspace_path=workspace,
        last_scanned_at=None,
    )
    return proj


def _execute_factory(
    dep_id_provider: Iterator[int],
    *,
    new_findings: int,
    new_stub_vulns: int,
    new_finding_ids: Iterator[int] | None = None,
    new_vuln_ids: Iterator[str] | None = None,
) -> AsyncMock:
    """Factory of an AsyncMock for ``session.execute``.

    Returns a result whose ``scalar_one_or_none`` behaves based on call
    order: dependency-id, finding-id (None when existing), vuln-id (None
    when existing).

    Implementation — a simple state machine: each returned result has a
    ``scalar_one_or_none`` method which on call takes the next item from
    the relevant iterator according to the request type.

    To avoid parsing SQL, we use a sequential counter: per dependency —
    two execute calls (insert + select id). Per vulnerability — two
    execute calls (vulnerability INSERT, finding INSERT).
    """
    # Prepare a stack of values: we will pop them in order.
    state: dict[str, object] = {"call": 0}

    finding_ids = new_finding_ids
    vuln_ids = new_vuln_ids

    def _next_dep_id():
        return next(dep_id_provider)

    new_findings_count = {"left": new_findings}
    new_stub_count = {"left": new_stub_vulns}

    async def _execute(stmt):
        state["call"] = int(state["call"]) + 1
        result = MagicMock()
        # Base sentinel — we infer the "nature" by what is obviously not
        # in the stmt. Instead of parsing — a simple round-robin based on
        # the counter. To keep the test deterministic, the stub always
        # returns scalar_one_or_none = None.
        # The specific behavior is configured via side_effect by the
        # calling tests. Here — a generic fallback.
        result.scalar_one_or_none = MagicMock(return_value=None)
        return result

    # This helper is useful only as a starter. In real tests it is more
    # convenient to intercept each execute via side_effect — see below.
    _ = _next_dep_id, finding_ids, vuln_ids, new_findings_count, new_stub_count
    return AsyncMock(side_effect=_execute)


# ---------------------------------------------------------------------------
# Tests.
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_analyze_project_raises_without_workspace_path() -> None:
    runner = _make_runner(
        TrivyReport(SchemaVersion=2, ArtifactName="/x", Results=[])
    )
    project = SimpleNamespace(id=1, workspace_path=None)
    session = MagicMock()

    with pytest.raises(ValueError):
        await analyze_project(session, runner, project)


@pytest.mark.asyncio
async def test_analyze_project_empty_report_returns_zero_stats() -> None:
    """Empty report — stats are zero, project.last_scanned_at is set."""
    runner = _make_runner(
        TrivyReport(SchemaVersion=2, ArtifactName="/x", Results=[])
    )
    project = _make_project()
    session = MagicMock()
    session.execute = AsyncMock()
    session.commit = AsyncMock()
    session.add = MagicMock()

    stats = await analyze_project(session, runner, project)

    assert isinstance(stats, ExposureStats)
    assert stats.packages_seen == 0
    assert stats.vulns_referenced == 0
    assert stats.findings_new == 0
    assert stats.vulns_unknown == 0
    assert project.last_scanned_at is not None
    session.commit.assert_awaited_once()


@pytest.mark.asyncio
async def test_analyze_project_processes_full_report() -> None:
    """Full fixture report: 3 dep, 2 vuln. Simulate the "new stubs + findings" case."""
    raw = FIXTURE.read_text(encoding="utf-8")
    report = TrivyReport.model_validate_json(raw)
    runner = _make_runner(report)
    project = _make_project()

    # Simulate a state machine on session.execute:
    # for each dep — insert + select-id (id=1,2,3).
    # for each vuln — INSERT vulnerability (returning id "CVE-..." => stub created),
    # INSERT finding (returning id 100/101).
    # Total per the fixture:
    #   3 dep x 2 execute = 6
    #   2 vuln x 2 execute = 4
    # 10 calls in total.
    sequence: list[object] = [
        # dep #1 (lodash): insert (None), select-id (1)
        None, 1,
        # dep #2 (express): insert (None), select-id (2)
        None, 2,
        # dep #3 (requests): insert (None), select-id (3)
        None, 3,
        # vuln #1 (CVE-2019-10744): stub vuln returning id "CVE-2019-10744",
        # finding returning id 100.
        "CVE-2019-10744", 100,
        # vuln #2 (CVE-2018-18074): stub returning id, finding returning id.
        "CVE-2018-18074", 101,
    ]

    iterator = iter(sequence)

    async def _execute(_stmt):
        result = MagicMock()
        result.scalar_one_or_none = MagicMock(return_value=next(iterator))
        return result

    session = MagicMock()
    session.execute = AsyncMock(side_effect=_execute)
    session.commit = AsyncMock()
    session.add = MagicMock()

    stats = await analyze_project(session, runner, project)

    assert stats.packages_seen == 3
    assert stats.vulns_referenced == 2
    assert stats.vulns_unknown == 2  # both vulnerabilities were new — stubs created
    assert stats.findings_new == 2
    assert stats.findings_existing == 0
    session.commit.assert_awaited_once()


@pytest.mark.asyncio
async def test_analyze_project_existing_vuln_and_finding() -> None:
    """If the vulnerability already exists (INSERT ... ON CONFLICT DO NOTHING returns None)
    and the finding already exists too — both counters go into *_existing."""
    raw = FIXTURE.read_text(encoding="utf-8")
    report = TrivyReport.model_validate_json(raw)
    runner = _make_runner(report)
    project = _make_project()

    sequence: list[object] = [
        # 3 dep x 2 execute = 6
        None, 1,
        None, 2,
        None, 3,
        # 2 vuln x 2 execute = 4. All return None -> existing.
        None, None,
        None, None,
    ]
    iterator = iter(sequence)

    async def _execute(_stmt):
        result = MagicMock()
        result.scalar_one_or_none = MagicMock(return_value=next(iterator))
        return result

    session = MagicMock()
    session.execute = AsyncMock(side_effect=_execute)
    session.commit = AsyncMock()
    session.add = MagicMock()

    stats = await analyze_project(session, runner, project)

    assert stats.vulns_unknown == 0  # nothing was created (it all existed)
    assert stats.findings_new == 0
    assert stats.findings_existing == 2


def test_exposure_stats_as_dict() -> None:
    stats = ExposureStats(
        packages_seen=3,
        findings_new=2,
        findings_existing=1,
        vulns_referenced=3,
        vulns_unknown=2,
    )
    assert stats.as_dict() == {
        "packages_seen": 3,
        "findings_new": 2,
        "findings_existing": 1,
        "vulns_referenced": 3,
        "vulns_unknown": 2,
    }
