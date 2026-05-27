"""Integration tests of the DB core against a real Postgres (testcontainers).

Runs only under the ``integration`` marker and requires docker.
If docker is unavailable — all cases skip with a clear message,
but are still **collected** by pytest (this matters for CI).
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
# Module-scoped fixture: Postgres container + alembic upgrade head.
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def postgres_url() -> Iterator[str]:
    """Bring up a PostgresContainer and return an async URL.

    If docker is missing — skip the whole module (but NOT a build error).
    """
    try:
        from testcontainers.postgres import PostgresContainer
    except Exception as exc:  # pragma: no cover - testcontainers is always in dev-deps
        pytest.skip(f"testcontainers not available: {exc}")

    try:
        container = PostgresContainer("postgres:16-alpine")
        container.start()
    except Exception as exc:
        pytest.skip(f"docker/postgres container unavailable: {exc}")

    try:
        # testcontainers gives a psycopg URL by default; we want asyncpg.
        raw_url = container.get_connection_url()
        async_url = raw_url.replace("postgresql+psycopg2", "postgresql+asyncpg").replace(
            "postgresql://", "postgresql+asyncpg://"
        )
        yield async_url
    finally:
        container.stop()


@pytest.fixture(scope="module")
def _alembic_upgraded(postgres_url: str, monkeypatch_module) -> Iterator[None]:
    """Run alembic upgrade head on the fresh container."""
    import os

    from alembic import command
    from alembic.config import Config

    # Reset the settings/engine cache so tests use our URL.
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
        # Close our engine's connection pool so the container can shut down.
        with contextlib.suppress(Exception):
            asyncio.run(session_mod.dispose_engine())
        session_mod.reset_engine_cache()
        if old_db is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = old_db
        get_settings.cache_clear()


@pytest.fixture(scope="module")
def monkeypatch_module():
    """Module-scoped monkeypatch (the standard pytest fixture is function-scoped only)."""
    from _pytest.monkeypatch import MonkeyPatch

    mp = MonkeyPatch()
    yield mp
    mp.undo()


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
async def test_can_insert_vulnerability(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    from datetime import UTC, datetime

    from sqlalchemy import select

    models = importlib.import_module("libs.common.db.models")
    Vulnerability = models.Vulnerability

    async for session in _fresh_session(postgres_url):
        v = Vulnerability(
            id="GHSA-test-0001",
            aliases=["CVE-2026-0001"],
            summary="example",
            details=None,
            severity_raw=None,
            published_at=None,
            modified_at=datetime.now(UTC),
            raw={"id": "GHSA-test-0001"},
        )
        session.add(v)
        await session.commit()

        result = await session.execute(
            select(Vulnerability).where(Vulnerability.id == "GHSA-test-0001")
        )
        loaded = result.scalar_one()
        assert loaded.aliases == ["CVE-2026-0001"]
        assert loaded.raw == {"id": "GHSA-test-0001"}

        # cleanup so neighboring tests do not stumble over an existing PK.
        await session.delete(loaded)
        await session.commit()


async def test_can_insert_history_with_fk(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    from datetime import UTC, datetime

    from sqlalchemy import select

    models = importlib.import_module("libs.common.db.models")
    Vulnerability = models.Vulnerability
    VulnerabilityHistory = models.VulnerabilityHistory

    async for session in _fresh_session(postgres_url):
        v = Vulnerability(
            id="GHSA-test-0002",
            modified_at=datetime.now(UTC),
            raw={"id": "GHSA-test-0002"},
        )
        session.add(v)
        await session.commit()

        h = VulnerabilityHistory(
            vuln_id="GHSA-test-0002",
            snapshot={"id": "GHSA-test-0002", "rev": 1},
            content_hash="a" * 64,
        )
        session.add(h)
        await session.commit()

        rows = (
            await session.execute(
                select(VulnerabilityHistory).where(
                    VulnerabilityHistory.vuln_id == "GHSA-test-0002"
                )
            )
        ).scalars().all()
        assert len(rows) == 1
        assert rows[0].snapshot == {"id": "GHSA-test-0002", "rev": 1}

        await session.delete(v)
        await session.commit()


async def test_cascade_delete_removes_history_and_sources(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    from datetime import UTC, datetime

    from sqlalchemy import func, select

    models = importlib.import_module("libs.common.db.models")
    Vulnerability = models.Vulnerability
    VulnerabilityHistory = models.VulnerabilityHistory
    VulnerabilitySource = models.VulnerabilitySource

    async for session in _fresh_session(postgres_url):
        v = Vulnerability(
            id="GHSA-test-0003",
            modified_at=datetime.now(UTC),
            raw={"id": "GHSA-test-0003"},
        )
        v.history.append(
            VulnerabilityHistory(
                snapshot={"x": 1},
                content_hash="b" * 64,
            )
        )
        v.sources.append(
            VulnerabilitySource(source="osv", raw={"src": "osv"})
        )
        v.sources.append(
            VulnerabilitySource(source="nvd", raw={"src": "nvd"})
        )
        session.add(v)
        await session.commit()

        # Check that the rows are in place.
        cnt_hist = (
            await session.execute(
                select(func.count())
                .select_from(VulnerabilityHistory)
                .where(VulnerabilityHistory.vuln_id == "GHSA-test-0003")
            )
        ).scalar_one()
        cnt_src = (
            await session.execute(
                select(func.count())
                .select_from(VulnerabilitySource)
                .where(VulnerabilitySource.vuln_id == "GHSA-test-0003")
            )
        ).scalar_one()
        assert cnt_hist == 1
        assert cnt_src == 2

        # Delete the parent — ON DELETE CASCADE must remove the children.
        await session.delete(v)
        await session.commit()

        cnt_hist_after = (
            await session.execute(
                select(func.count())
                .select_from(VulnerabilityHistory)
                .where(VulnerabilityHistory.vuln_id == "GHSA-test-0003")
            )
        ).scalar_one()
        cnt_src_after = (
            await session.execute(
                select(func.count())
                .select_from(VulnerabilitySource)
                .where(VulnerabilitySource.vuln_id == "GHSA-test-0003")
            )
        ).scalar_one()
        assert cnt_hist_after == 0
        assert cnt_src_after == 0


async def test_sources_composite_pk_unique(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """A repeated (vuln_id, source) insert must fail with IntegrityError."""
    from datetime import UTC, datetime

    from sqlalchemy.exc import IntegrityError

    models = importlib.import_module("libs.common.db.models")
    Vulnerability = models.Vulnerability
    VulnerabilitySource = models.VulnerabilitySource

    async for session in _fresh_session(postgres_url):
        v = Vulnerability(
            id="GHSA-test-0004",
            modified_at=datetime.now(UTC),
            raw={"id": "GHSA-test-0004"},
        )
        session.add(v)
        session.add(VulnerabilitySource(vuln_id="GHSA-test-0004", source="osv", raw={}))
        await session.commit()

    # New session — otherwise an error rolls back the current transactional frame.
    async for session in _fresh_session(postgres_url):
        session.add(VulnerabilitySource(vuln_id="GHSA-test-0004", source="osv", raw={}))
        with pytest.raises(IntegrityError):
            await session.commit()
        await session.rollback()

    # cleanup
    async for session in _fresh_session(postgres_url):
        from sqlalchemy import select

        v = (
            await session.execute(
                select(Vulnerability).where(Vulnerability.id == "GHSA-test-0004")
            )
        ).scalar_one()
        await session.delete(v)
        await session.commit()
