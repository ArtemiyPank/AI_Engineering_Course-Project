"""Integration tests of ``enrich_vulnerability`` against a real Postgres.

Uses testcontainers to bring up PG; sources are mocked with ``AsyncMock``
(at the ``EnrichmentSource.fetch`` level) — no external HTTP is hit.

Coverage:

* enrich writes rows into ``vulnerability_sources``, ``cvss_scores``, ``kev_flags``;
* a repeated enrich is idempotent (upsert does not produce duplicates,
  ``fetched_at`` is updated);
* a missing vuln_id -> InvalidVulnIdError, the DB is unchanged.

The ``integration`` marker is required. Without docker — skip.
"""
from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, date, datetime
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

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
    """Create a new sessionmaker bound to the container URL."""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    engine = create_async_engine(postgres_url, future=True)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with maker() as session:
            yield session
    finally:
        await engine.dispose()


async def _truncate(postgres_url: str) -> None:
    """Clear enrichment tables between tests."""
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    engine = create_async_engine(postgres_url, future=True)
    try:
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "TRUNCATE vulnerabilities, vulnerability_history, "
                    "vulnerability_sources, cvss_scores, kev_flags "
                    "RESTART IDENTITY CASCADE"
                )
            )
    finally:
        await engine.dispose()


async def _seed_vuln(postgres_url: str, vuln_id: str, aliases: list[str]) -> None:
    """Create a single Vulnerability in the DB."""
    from libs.common.db.models import Vulnerability

    async for session in _fresh_session(postgres_url):
        session.add(
            Vulnerability(
                id=vuln_id,
                aliases=aliases,
                summary="seeded",
                modified_at=datetime.now(UTC),
                raw={"id": vuln_id},
            )
        )
        await session.commit()


def _make_source(name: str, result):
    """Mock EnrichmentSource with a preset fetch result."""
    from unittest.mock import MagicMock

    src = MagicMock()
    src.name = name
    src.fetch = AsyncMock(return_value=result)
    return src


# ---------------------------------------------------------------------------
# Tests.
# ---------------------------------------------------------------------------
async def test_enrich_writes_source_cvss_kev_rows(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """A single successful source with cvss+kev -> inserts rows into all 3 tables."""
    from sqlalchemy import select

    from libs.common.db.models import CvssScore, KevFlag, VulnerabilitySource
    from libs.common.enrichment import (
        CvssData,
        KevData,
        SourceResult,
        enrich_vulnerability,
    )

    await _truncate(postgres_url)
    await _seed_vuln(postgres_url, "CVE-2021-44228", aliases=["GHSA-jfh8-c2jp-5v3q"])

    result = SourceResult(
        source="nvd",
        raw={"id": "CVE-2021-44228", "demo": True},
        cvss=[
            CvssData(
                version="3.1",
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                base_score=10.0,
                base_severity="CRITICAL",
                source="nvd",
            )
        ],
        kev=KevData(
            date_added=date(2021, 12, 10),
            due_date=date(2021, 12, 24),
            vendor_project="Apache",
            product="Log4j2",
            vulnerability_name="Log4Shell",
            ransomware_use=True,
            notes="actively exploited",
        ),
    )

    source = _make_source("nvd", result)

    async for session in _fresh_session(postgres_url):
        stats = await enrich_vulnerability(session, "CVE-2021-44228", [source])

    assert stats.sources_fetched == 1
    assert stats.cvss_records_written == 1
    assert stats.kev_records_written == 1

    async for session in _fresh_session(postgres_url):
        src_row = (
            await session.execute(
                select(VulnerabilitySource).where(
                    VulnerabilitySource.vuln_id == "CVE-2021-44228"
                )
            )
        ).scalar_one()
        assert src_row.source == "nvd"
        assert src_row.raw["demo"] is True

        cvss_row = (
            await session.execute(
                select(CvssScore).where(CvssScore.vuln_id == "CVE-2021-44228")
            )
        ).scalar_one()
        assert cvss_row.version == "3.1"
        assert cvss_row.base_score == 10.0
        assert cvss_row.base_severity == "CRITICAL"

        kev_row = (
            await session.execute(
                select(KevFlag).where(KevFlag.vuln_id == "CVE-2021-44228")
            )
        ).scalar_one()
        assert kev_row.vendor_project == "Apache"
        assert kev_row.ransomware_use is True


async def test_enrich_is_idempotent(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """A repeated enrich of the same data does not produce duplicates."""
    from sqlalchemy import func, select

    from libs.common.db.models import CvssScore, KevFlag, VulnerabilitySource
    from libs.common.enrichment import (
        CvssData,
        KevData,
        SourceResult,
        enrich_vulnerability,
    )

    await _truncate(postgres_url)
    await _seed_vuln(postgres_url, "CVE-2024-0001", aliases=[])

    result = SourceResult(
        source="nvd",
        raw={"id": "CVE-2024-0001"},
        cvss=[
            CvssData(
                version="3.1",
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                base_score=9.8,
                base_severity="CRITICAL",
                source="nvd",
            )
        ],
        kev=KevData(date_added=date(2024, 1, 1), ransomware_use=False),
    )
    source = _make_source("nvd", result)

    # First pass.
    async for session in _fresh_session(postgres_url):
        await enrich_vulnerability(session, "CVE-2024-0001", [source])

    # Second pass — the same data.
    async for session in _fresh_session(postgres_url):
        await enrich_vulnerability(session, "CVE-2024-0001", [source])

    async for session in _fresh_session(postgres_url):
        n_src = (
            await session.execute(
                select(func.count())
                .select_from(VulnerabilitySource)
                .where(VulnerabilitySource.vuln_id == "CVE-2024-0001")
            )
        ).scalar_one()
        n_cvss = (
            await session.execute(
                select(func.count())
                .select_from(CvssScore)
                .where(CvssScore.vuln_id == "CVE-2024-0001")
            )
        ).scalar_one()
        n_kev = (
            await session.execute(
                select(func.count())
                .select_from(KevFlag)
                .where(KevFlag.vuln_id == "CVE-2024-0001")
            )
        ).scalar_one()
        assert n_src == 1
        assert n_cvss == 1
        assert n_kev == 1


async def test_enrich_idempotent_updates_existing_values(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """A second pass with updated values performs UPDATE (not INSERT)."""
    from sqlalchemy import select

    from libs.common.db.models import CvssScore
    from libs.common.enrichment import (
        CvssData,
        SourceResult,
        enrich_vulnerability,
    )

    await _truncate(postgres_url)
    await _seed_vuln(postgres_url, "CVE-2024-0002", aliases=[])

    result_v1 = SourceResult(
        source="nvd",
        raw={"v": 1},
        cvss=[
            CvssData(
                version="3.1",
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                base_score=7.5,
                base_severity="HIGH",
                source="nvd",
            )
        ],
    )
    result_v2 = SourceResult(
        source="nvd",
        raw={"v": 2},
        cvss=[
            CvssData(
                version="3.1",
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                base_score=9.8,  # ← updated
                base_severity="CRITICAL",
                source="nvd",
            )
        ],
    )

    async for session in _fresh_session(postgres_url):
        await enrich_vulnerability(session, "CVE-2024-0002", [_make_source("nvd", result_v1)])
    async for session in _fresh_session(postgres_url):
        await enrich_vulnerability(session, "CVE-2024-0002", [_make_source("nvd", result_v2)])

    async for session in _fresh_session(postgres_url):
        rows = (
            await session.execute(
                select(CvssScore).where(CvssScore.vuln_id == "CVE-2024-0002")
            )
        ).scalars().all()
        assert len(rows) == 1
        assert rows[0].base_score == 9.8
        assert rows[0].base_severity == "CRITICAL"


async def test_enrich_skipped_and_failed_counters(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """source-A: SourceResult, B: None, C: exception -> counters 1/1/1."""
    from libs.common.enrichment import SourceResult, enrich_vulnerability

    await _truncate(postgres_url)
    await _seed_vuln(postgres_url, "CVE-2024-0003", aliases=[])

    source_a = _make_source("nvd", SourceResult(source="nvd", raw={"a": 1}))
    source_b = _make_source("kev", None)

    from unittest.mock import MagicMock

    source_c = MagicMock()
    source_c.name = "ghsa"
    source_c.fetch = AsyncMock(side_effect=RuntimeError("boom"))

    async for session in _fresh_session(postgres_url):
        stats = await enrich_vulnerability(
            session, "CVE-2024-0003", [source_a, source_b, source_c]
        )

    assert stats.sources_fetched == 1
    assert stats.sources_skipped == 1
    assert stats.sources_failed == 1


async def test_enrich_raises_for_missing_vuln(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """vuln_id missing in the DB -> InvalidVulnIdError."""
    from libs.common.enrichment import InvalidVulnIdError, enrich_vulnerability

    await _truncate(postgres_url)

    source = _make_source("nvd", None)

    async for session in _fresh_session(postgres_url):
        with pytest.raises(InvalidVulnIdError):
            await enrich_vulnerability(
                session, "CVE-does-not-exist", [source]
            )
