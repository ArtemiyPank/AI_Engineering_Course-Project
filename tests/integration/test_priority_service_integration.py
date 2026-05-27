"""Integration tests of the priority service against a real Postgres (Phase 3).

Coverage:

* ``score_vulnerability`` with :class:`RulePriorityProvider` writes a single
  row into ``priority_scores`` (CVSS 7.5 + KEV -> 11.25 clamped to 10.0).
* A repeated score (same provider) — UPDATE via UPSERT, not a duplicate.
* score with provider="rule" then "ai" — two independent rows.

The ``integration`` marker is required. Without docker — skip.
"""
from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, date, datetime
from pathlib import Path
from typing import ClassVar

import pytest

from libs.common.priority import PriorityContext, PriorityProvider, PriorityResult

pytestmark = pytest.mark.integration

PROJECT_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# Containers + alembic.
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def postgres_url() -> Iterator[str]:
    try:
        from testcontainers.postgres import PostgresContainer
    except Exception as exc:  # pragma: no cover
        pytest.skip(f"testcontainers not available: {exc}")

    try:
        container = PostgresContainer("postgres:16-alpine")
        container.start()
    except Exception as exc:
        pytest.skip(f"docker/postgres container unavailable: {exc}")

    try:
        raw_url = container.get_connection_url()
        async_url = raw_url.replace("postgresql+psycopg2", "postgresql+asyncpg").replace(
            "postgresql://", "postgresql+asyncpg://"
        )
        yield async_url
    finally:
        container.stop()


@pytest.fixture(scope="module")
def _alembic_upgraded(postgres_url: str) -> Iterator[None]:
    """Run alembic upgrade head on the fresh container."""
    import os

    from alembic import command
    from alembic.config import Config

    from libs.common.config import get_settings
    from libs.common.db import session as session_mod

    old_db = os.environ.get("DATABASE_URL")
    os.environ["DATABASE_URL"] = postgres_url
    get_settings.cache_clear()
    session_mod.reset_engine_cache()

    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", postgres_url)

    try:
        command.upgrade(cfg, "head")
        yield
    finally:
        with contextlib.suppress(Exception):
            asyncio.run(session_mod.dispose_engine())
        session_mod.reset_engine_cache()
        if old_db is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = old_db
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------
async def _fresh_session(postgres_url: str) -> AsyncIterator:
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    engine = create_async_engine(postgres_url, future=True)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with maker() as session:
            yield session
    finally:
        await engine.dispose()


async def _truncate(postgres_url: str) -> None:
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    engine = create_async_engine(postgres_url, future=True)
    try:
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "TRUNCATE vulnerabilities, vulnerability_history, "
                    "vulnerability_sources, cvss_scores, kev_flags, priority_scores "
                    "RESTART IDENTITY CASCADE"
                )
            )
    finally:
        await engine.dispose()


async def _seed_vuln_with_cvss_kev(
    postgres_url: str,
    vuln_id: str,
    *,
    cvss_score: float | None = None,
    cvss_version: str = "3.1",
    kev: bool = False,
    ransomware_use: bool = False,
    modified_at: datetime | None = None,
) -> None:
    from libs.common.db.models import CvssScore, KevFlag, Vulnerability

    async for session in _fresh_session(postgres_url):
        session.add(
            Vulnerability(
                id=vuln_id,
                aliases=[],
                summary="seeded",
                modified_at=modified_at or datetime(2024, 1, 1, tzinfo=UTC),
                raw={"id": vuln_id},
            )
        )
        await session.commit()

    async for session in _fresh_session(postgres_url):
        if cvss_score is not None:
            session.add(
                CvssScore(
                    vuln_id=vuln_id,
                    version=cvss_version,
                    vector="CVSS:3.1/AV:N",
                    base_score=cvss_score,
                    base_severity="HIGH",
                    source="nvd",
                )
            )
        if kev:
            session.add(
                KevFlag(
                    vuln_id=vuln_id,
                    date_added=date(2024, 1, 1),
                    ransomware_use=ransomware_use,
                )
            )
        await session.commit()


# ---------------------------------------------------------------------------
# Pluggable test provider (deterministic, does not depend on RulePriorityProvider).
# ---------------------------------------------------------------------------
class _FixedProvider(PriorityProvider):
    name: ClassVar[str]

    def __init__(self, name: str, result: PriorityResult) -> None:
        # instance-local name (test-only)
        type(self).name = name  # type: ignore[misc]
        self._result = result

    async def score(self, ctx: PriorityContext) -> PriorityResult:
        return self._result


# ---------------------------------------------------------------------------
# Tests.
# ---------------------------------------------------------------------------
async def test_score_vulnerability_with_rule_provider_persists(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """Seed: vuln + CVSS(7.5) + KEV -> RulePriorityProvider -> score=10.0 (clamped)."""
    from sqlalchemy import select

    from libs.common.db.models import PriorityScore
    from libs.common.priority import RulePriorityProvider
    from libs.common.priority.service import score_vulnerability

    await _truncate(postgres_url)
    await _seed_vuln_with_cvss_kev(
        postgres_url,
        "CVE-2026-9001",
        cvss_score=7.5,
        kev=True,
    )

    async for session in _fresh_session(postgres_url):
        result = await score_vulnerability(
            session, "CVE-2026-9001", RulePriorityProvider()
        )
    assert result.score == 10.0  # 7.5 * 1.5 = 11.25 -> clamp

    async for session in _fresh_session(postgres_url):
        rows = (
            await session.execute(
                select(PriorityScore).where(PriorityScore.vuln_id == "CVE-2026-9001")
            )
        ).scalars().all()
        assert len(rows) == 1
        assert rows[0].computed_by == "rule"
        assert rows[0].score == 10.0
        assert rows[0].factors.get("kev_known_exploited") is True
        assert rows[0].reasoning is not None


async def test_score_vulnerability_is_idempotent_for_same_provider(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """A repeated score with the same provider — UPDATE (one row, not a duplicate)."""
    from sqlalchemy import func, select

    from libs.common.db.models import PriorityScore
    from libs.common.priority import RulePriorityProvider
    from libs.common.priority.service import score_vulnerability

    await _truncate(postgres_url)
    await _seed_vuln_with_cvss_kev(postgres_url, "CVE-2026-9002", cvss_score=7.5)

    async for session in _fresh_session(postgres_url):
        await score_vulnerability(session, "CVE-2026-9002", RulePriorityProvider())

    async for session in _fresh_session(postgres_url):
        await score_vulnerability(session, "CVE-2026-9002", RulePriorityProvider())

    async for session in _fresh_session(postgres_url):
        cnt = (
            await session.execute(
                select(func.count())
                .select_from(PriorityScore)
                .where(PriorityScore.vuln_id == "CVE-2026-9002")
            )
        ).scalar_one()
        assert cnt == 1


async def test_score_with_rule_then_ai_creates_two_rows(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """Different provider_name values -> two independent rows."""
    from sqlalchemy import select

    from libs.common.db.models import PriorityScore
    from libs.common.priority import RulePriorityProvider
    from libs.common.priority.service import score_vulnerability

    await _truncate(postgres_url)
    await _seed_vuln_with_cvss_kev(postgres_url, "CVE-2026-9003", cvss_score=6.0)

    async for session in _fresh_session(postgres_url):
        await score_vulnerability(session, "CVE-2026-9003", RulePriorityProvider())

    fake_ai = _FixedProvider(
        "ai", PriorityResult(score=8.5, factors={"model": "claude"}, reasoning="ai")
    )
    async for session in _fresh_session(postgres_url):
        await score_vulnerability(session, "CVE-2026-9003", fake_ai)

    async for session in _fresh_session(postgres_url):
        rows = (
            await session.execute(
                select(PriorityScore)
                .where(PriorityScore.vuln_id == "CVE-2026-9003")
                .order_by(PriorityScore.computed_by)
            )
        ).scalars().all()
        kinds = {r.computed_by for r in rows}
        assert kinds == {"rule", "ai"}
        ai_row = next(r for r in rows if r.computed_by == "ai")
        assert ai_row.score == 8.5
        assert ai_row.factors == {"model": "claude"}
