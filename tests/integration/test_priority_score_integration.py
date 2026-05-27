"""Integration tests of the PriorityScore model against Postgres (Phase 3).

Runs under the ``integration`` marker and requires docker.
If docker is unavailable — all cases skip.
"""
from __future__ import annotations

import asyncio
import contextlib
import importlib
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration

PROJECT_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# Module-scoped fixtures: Postgres container + alembic upgrade head.
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def postgres_url() -> Iterator[str]:
    """Bring up a PostgresContainer and return an async URL."""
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
def monkeypatch_module():
    """Module-scoped monkeypatch."""
    from _pytest.monkeypatch import MonkeyPatch

    mp = MonkeyPatch()
    yield mp
    mp.undo()


@pytest.fixture(scope="module")
def _alembic_upgraded(postgres_url: str, monkeypatch_module) -> Iterator[None]:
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
    """Create a new sessionmaker bound to the container URL."""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    engine = create_async_engine(postgres_url, future=True)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with maker() as session:
            yield session
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# Tests.
# ---------------------------------------------------------------------------
async def test_priority_scores_table_exists_after_upgrade(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """After alembic upgrade head the priority_scores table exists."""
    from sqlalchemy import text

    async for session in _fresh_session(postgres_url):
        result = await session.execute(
            text(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public'"
            )
        )
        tables = {row[0] for row in result.all()}
        assert "priority_scores" in tables


async def test_insert_two_priority_scores_per_vuln(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """Can store rule and ai scores for a single vulnerability (different computed_by)."""
    from datetime import UTC, datetime

    from sqlalchemy import select

    models = importlib.import_module("libs.common.db.models")
    Vulnerability = models.Vulnerability
    PriorityScore = models.PriorityScore

    async for session in _fresh_session(postgres_url):
        v = Vulnerability(
            id="CVE-2026-3001",
            modified_at=datetime.now(UTC),
            raw={"id": "CVE-2026-3001"},
        )
        session.add(v)
        await session.commit()

        session.add(
            PriorityScore(
                vuln_id="CVE-2026-3001",
                computed_by="rule",
                score=7.5,
                factors={"cvss": 9.8, "kev": True},
                reasoning="KEV + high CVSS",
            )
        )
        session.add(
            PriorityScore(
                vuln_id="CVE-2026-3001",
                computed_by="ai",
                score=8.2,
                factors={"model": "claude", "confidence": 0.9},
                reasoning="AI-derived priority",
            )
        )
        await session.commit()

        rows = (
            await session.execute(
                select(PriorityScore).where(PriorityScore.vuln_id == "CVE-2026-3001")
            )
        ).scalars().all()
        kinds = {r.computed_by for r in rows}
        assert kinds == {"rule", "ai"}
        # cleanup
        await session.delete(v)
        await session.commit()


async def test_priority_score_duplicate_pk_raises_integrity(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """A duplicate (vuln_id, computed_by) must fail with IntegrityError."""
    from datetime import UTC, datetime

    from sqlalchemy.exc import IntegrityError

    models = importlib.import_module("libs.common.db.models")
    Vulnerability = models.Vulnerability
    PriorityScore = models.PriorityScore

    async for session in _fresh_session(postgres_url):
        v = Vulnerability(
            id="CVE-2026-3002",
            modified_at=datetime.now(UTC),
            raw={"id": "CVE-2026-3002"},
        )
        session.add(v)
        session.add(
            PriorityScore(
                vuln_id="CVE-2026-3002",
                computed_by="rule",
                score=5.0,
                factors={},
            )
        )
        await session.commit()

    async for session in _fresh_session(postgres_url):
        session.add(
            PriorityScore(
                vuln_id="CVE-2026-3002",
                computed_by="rule",
                score=6.0,
                factors={"reweighted": True},
            )
        )
        with pytest.raises(IntegrityError):
            await session.commit()
        await session.rollback()

    # cleanup
    async for session in _fresh_session(postgres_url):
        from sqlalchemy import select

        v = (
            await session.execute(
                select(Vulnerability).where(Vulnerability.id == "CVE-2026-3002")
            )
        ).scalar_one()
        await session.delete(v)
        await session.commit()


async def test_cascade_delete_removes_priority_scores(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """Deleting a Vulnerability cascades to the related priority_scores."""
    from datetime import UTC, datetime

    from sqlalchemy import func, select

    models = importlib.import_module("libs.common.db.models")
    Vulnerability = models.Vulnerability
    PriorityScore = models.PriorityScore

    async for session in _fresh_session(postgres_url):
        v = Vulnerability(
            id="CVE-2026-3003",
            modified_at=datetime.now(UTC),
            raw={"id": "CVE-2026-3003"},
        )
        v.priority_scores.append(
            PriorityScore(
                computed_by="rule",
                score=4.5,
                factors={"cvss": 7.0},
                reasoning="rule-based",
            )
        )
        v.priority_scores.append(
            PriorityScore(
                computed_by="ai",
                score=6.1,
                factors={"model": "claude"},
            )
        )
        session.add(v)
        await session.commit()

        cnt = (
            await session.execute(
                select(func.count())
                .select_from(PriorityScore)
                .where(PriorityScore.vuln_id == "CVE-2026-3003")
            )
        ).scalar_one()
        assert cnt == 2

        await session.delete(v)
        await session.commit()

        cnt_after = (
            await session.execute(
                select(func.count())
                .select_from(PriorityScore)
                .where(PriorityScore.vuln_id == "CVE-2026-3003")
            )
        ).scalar_one()
        assert cnt_after == 0
