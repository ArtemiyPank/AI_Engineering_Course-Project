"""Integration tests of enrichment models (CvssScore, KevFlag) against Postgres.

Runs only under the ``integration`` marker and requires docker.
If docker is unavailable — all cases skip with a clear message,
but are still **collected** by pytest.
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
async def test_enrichment_tables_exist_after_upgrade(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """After alembic upgrade head the cvss_scores and kev_flags tables exist."""
    from sqlalchemy import text

    async for session in _fresh_session(postgres_url):
        result = await session.execute(
            text(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public'"
            )
        )
        tables = {row[0] for row in result.all()}
        assert "cvss_scores" in tables
        assert "kev_flags" in tables


async def test_can_insert_vulnerability_with_cvss_score(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """Can create a Vulnerability + CvssScore with FK and commit."""
    from datetime import UTC, datetime

    from sqlalchemy import select

    models = importlib.import_module("libs.common.db.models")
    Vulnerability = models.Vulnerability
    CvssScore = models.CvssScore

    async for session in _fresh_session(postgres_url):
        v = Vulnerability(
            id="CVE-2026-1001",
            modified_at=datetime.now(UTC),
            raw={"id": "CVE-2026-1001"},
        )
        session.add(v)
        await session.commit()

        score = CvssScore(
            vuln_id="CVE-2026-1001",
            version="3.1",
            vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            base_score=9.8,
            base_severity="CRITICAL",
            exploitability_score=3.9,
            impact_score=5.9,
            source="nvd",
        )
        session.add(score)
        await session.commit()

        loaded = (
            await session.execute(
                select(CvssScore).where(CvssScore.vuln_id == "CVE-2026-1001")
            )
        ).scalar_one()
        assert loaded.version == "3.1"
        assert loaded.base_score == 9.8
        assert loaded.base_severity == "CRITICAL"
        assert loaded.source == "nvd"

        # cleanup
        await session.delete(v)
        await session.commit()


async def test_cascade_delete_removes_cvss_and_kev(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """Deleting a Vulnerability cascades to CvssScore and KevFlag."""
    from datetime import UTC, date, datetime

    from sqlalchemy import func, select

    models = importlib.import_module("libs.common.db.models")
    Vulnerability = models.Vulnerability
    CvssScore = models.CvssScore
    KevFlag = models.KevFlag

    async for session in _fresh_session(postgres_url):
        v = Vulnerability(
            id="CVE-2026-1002",
            modified_at=datetime.now(UTC),
            raw={"id": "CVE-2026-1002"},
        )
        v.cvss_scores.append(
            CvssScore(
                version="3.1",
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                base_score=9.8,
                base_severity="CRITICAL",
                source="nvd",
            )
        )
        v.kev_flag = KevFlag(
            date_added=date(2026, 1, 15),
            due_date=date(2026, 2, 5),
            vendor_project="Acme",
            product="Widget",
            vulnerability_name="Remote Code Execution",
            ransomware_use=True,
            notes="seen in the wild",
        )
        session.add(v)
        await session.commit()

        cnt_cvss = (
            await session.execute(
                select(func.count())
                .select_from(CvssScore)
                .where(CvssScore.vuln_id == "CVE-2026-1002")
            )
        ).scalar_one()
        cnt_kev = (
            await session.execute(
                select(func.count())
                .select_from(KevFlag)
                .where(KevFlag.vuln_id == "CVE-2026-1002")
            )
        ).scalar_one()
        assert cnt_cvss == 1
        assert cnt_kev == 1

        await session.delete(v)
        await session.commit()

        cnt_cvss_after = (
            await session.execute(
                select(func.count())
                .select_from(CvssScore)
                .where(CvssScore.vuln_id == "CVE-2026-1002")
            )
        ).scalar_one()
        cnt_kev_after = (
            await session.execute(
                select(func.count())
                .select_from(KevFlag)
                .where(KevFlag.vuln_id == "CVE-2026-1002")
            )
        ).scalar_one()
        assert cnt_cvss_after == 0
        assert cnt_kev_after == 0


async def test_multiple_cvss_versions_per_vulnerability(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """The composite PK allows storing several CvssScore rows with different versions."""
    from datetime import UTC, datetime

    from sqlalchemy import select

    models = importlib.import_module("libs.common.db.models")
    Vulnerability = models.Vulnerability
    CvssScore = models.CvssScore

    async for session in _fresh_session(postgres_url):
        v = Vulnerability(
            id="CVE-2026-1003",
            modified_at=datetime.now(UTC),
            raw={"id": "CVE-2026-1003"},
        )
        session.add(v)
        await session.commit()

        session.add(
            CvssScore(
                vuln_id="CVE-2026-1003",
                version="3.1",
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                base_score=9.8,
                source="nvd",
            )
        )
        session.add(
            CvssScore(
                vuln_id="CVE-2026-1003",
                version="4.0",
                vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                base_score=9.3,
                source="nvd",
            )
        )
        await session.commit()

        rows = (
            await session.execute(
                select(CvssScore).where(CvssScore.vuln_id == "CVE-2026-1003")
            )
        ).scalars().all()
        versions = {r.version for r in rows}
        assert versions == {"3.1", "4.0"}

        # cleanup
        await session.delete(v)
        await session.commit()


async def test_cvss_score_composite_pk_unique(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """A duplicate (vuln_id, version) must fail with IntegrityError."""
    from datetime import UTC, datetime

    from sqlalchemy.exc import IntegrityError

    models = importlib.import_module("libs.common.db.models")
    Vulnerability = models.Vulnerability
    CvssScore = models.CvssScore

    async for session in _fresh_session(postgres_url):
        v = Vulnerability(
            id="CVE-2026-1004",
            modified_at=datetime.now(UTC),
            raw={"id": "CVE-2026-1004"},
        )
        session.add(v)
        session.add(
            CvssScore(
                vuln_id="CVE-2026-1004",
                version="3.1",
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                base_score=9.8,
                source="nvd",
            )
        )
        await session.commit()

    async for session in _fresh_session(postgres_url):
        session.add(
            CvssScore(
                vuln_id="CVE-2026-1004",
                version="3.1",
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                base_score=9.8,
                source="ghsa",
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
                select(Vulnerability).where(Vulnerability.id == "CVE-2026-1004")
            )
        ).scalar_one()
        await session.delete(v)
        await session.commit()
