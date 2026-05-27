"""Integration tests of the Collector business logic against real Postgres + Redis.

Uses testcontainers to bring up the containers; respx — to mock OSV archives.
If docker is unavailable — the fixtures skip the whole module.
"""
from __future__ import annotations

import asyncio
import contextlib
import io
import json
import zipfile
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
import respx
from httpx import Response

pytestmark = pytest.mark.integration

PROJECT_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# Containers + alembic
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
def redis_url() -> Iterator[str]:
    try:
        from testcontainers.redis import RedisContainer
    except Exception as exc:  # pragma: no cover
        pytest.skip(f"testcontainers[redis] not available: {exc}")

    try:
        container = RedisContainer("redis:7-alpine")
        container.start()
    except Exception as exc:
        pytest.skip(f"docker/redis container unavailable: {exc}")

    try:
        host = container.get_container_host_ip()
        port = container.get_exposed_port(6379)
        yield f"redis://{host}:{port}/0"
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
# Helpers
# ---------------------------------------------------------------------------
def _build_ecosystem_zip(records: list[dict]) -> bytes:
    """Build an in-memory zip with OSV JSON files."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rec in records:
            zf.writestr(f"{rec['id']}.json", json.dumps(rec))
    return buf.getvalue()


def _sample_records(n: int = 2) -> list[dict]:
    """Generate n minimal OSV records with different id/modified."""
    base = datetime(2024, 5, 1, 10, 0, 0, tzinfo=UTC)
    out = []
    for i in range(n):
        out.append(
            {
                "id": f"GHSA-itest-{i:04d}",
                "modified": (base.replace(day=1 + i)).isoformat(),
                "summary": f"summary {i}",
                "aliases": [f"CVE-2024-{1000 + i}"],
            }
        )
    return out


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
    """Clear tables between tests (instead of drop/create — faster)."""
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    engine = create_async_engine(postgres_url, future=True)
    try:
        async with engine.begin() as conn:
            # CASCADE — also removes history and sources.
            await conn.execute(
                text(
                    "TRUNCATE vulnerabilities, vulnerability_history, "
                    "vulnerability_sources RESTART IDENTITY CASCADE"
                )
            )
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
async def test_sync_empty_db_inserts_all(
    postgres_url: str, redis_url: str, _alembic_upgraded: None
) -> None:
    """Empty DB + a zip with 2 vulnerabilities -> 2 insert, 2 history rows."""
    from sqlalchemy import func, select

    from libs.common.clients.osv import OSVClient
    from libs.common.collector.sync import sync_ecosystem
    from libs.common.db.models import Vulnerability, VulnerabilityHistory

    await _truncate(postgres_url)

    records = _sample_records(2)
    zip_bytes = _build_ecosystem_zip(records)

    from redis.asyncio import Redis

    redis = Redis.from_url(redis_url, decode_responses=False)
    try:
        async with respx.mock() as router:
            router.get(
                "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
            ).mock(return_value=Response(200, content=zip_bytes))

            async with OSVClient() as client:
                async for session in _fresh_session(postgres_url):
                    stats = await sync_ecosystem(
                        session, redis, client, "PyPI"
                    )

        assert stats.new == 2
        assert stats.updated == 0
        assert stats.unchanged == 0
        assert stats.errors == 0

        async for session in _fresh_session(postgres_url):
            cnt_vuln = (
                await session.execute(select(func.count()).select_from(Vulnerability))
            ).scalar_one()
            cnt_hist = (
                await session.execute(
                    select(func.count()).select_from(VulnerabilityHistory)
                )
            ).scalar_one()
            assert cnt_vuln == 2
            assert cnt_hist == 2
    finally:
        await redis.aclose()


async def test_sync_second_run_unchanged(
    postgres_url: str, redis_url: str, _alembic_upgraded: None
) -> None:
    """The same zip twice -> the second time unchanged=2, history still 2."""
    from sqlalchemy import func, select

    from libs.common.clients.osv import OSVClient
    from libs.common.collector.sync import sync_ecosystem
    from libs.common.db.models import VulnerabilityHistory

    await _truncate(postgres_url)

    records = _sample_records(2)
    zip_bytes = _build_ecosystem_zip(records)

    from redis.asyncio import Redis

    redis = Redis.from_url(redis_url, decode_responses=False)
    try:
        async with respx.mock() as router:
            router.get(
                "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
            ).mock(return_value=Response(200, content=zip_bytes))

            async with OSVClient() as client:
                async for session in _fresh_session(postgres_url):
                    stats1 = await sync_ecosystem(session, redis, client, "PyPI")
                assert stats1.new == 2

                async for session in _fresh_session(postgres_url):
                    stats2 = await sync_ecosystem(session, redis, client, "PyPI")

        assert stats2.new == 0
        assert stats2.updated == 0
        assert stats2.unchanged == 2
        assert stats2.errors == 0

        async for session in _fresh_session(postgres_url):
            cnt_hist = (
                await session.execute(
                    select(func.count()).select_from(VulnerabilityHistory)
                )
            ).scalar_one()
            assert cnt_hist == 2
    finally:
        await redis.aclose()


async def test_sync_updated_record_appends_history(
    postgres_url: str, redis_url: str, _alembic_upgraded: None
) -> None:
    """summary changes -> updated=1, history is now 2 for that id."""
    from sqlalchemy import func, select

    from libs.common.clients.osv import OSVClient
    from libs.common.collector.sync import sync_ecosystem
    from libs.common.db.models import Vulnerability, VulnerabilityHistory

    await _truncate(postgres_url)

    rec_v1 = {
        "id": "GHSA-update-0001",
        "modified": "2024-05-01T10:00:00Z",
        "summary": "original summary",
    }
    rec_v2 = {**rec_v1, "summary": "MODIFIED summary"}

    from redis.asyncio import Redis

    redis = Redis.from_url(redis_url, decode_responses=False)
    try:
        async with respx.mock() as router:
            route = router.get(
                "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
            )
            route.side_effect = [
                Response(200, content=_build_ecosystem_zip([rec_v1])),
                Response(200, content=_build_ecosystem_zip([rec_v2])),
            ]

            async with OSVClient() as client:
                async for session in _fresh_session(postgres_url):
                    stats1 = await sync_ecosystem(session, redis, client, "PyPI")
                assert stats1.new == 1

                async for session in _fresh_session(postgres_url):
                    stats2 = await sync_ecosystem(session, redis, client, "PyPI")

        assert stats2.new == 0
        assert stats2.updated == 1
        assert stats2.unchanged == 0
        assert stats2.errors == 0

        async for session in _fresh_session(postgres_url):
            cnt_hist = (
                await session.execute(
                    select(func.count())
                    .select_from(VulnerabilityHistory)
                    .where(VulnerabilityHistory.vuln_id == "GHSA-update-0001")
                )
            ).scalar_one()
            assert cnt_hist == 2

            loaded = (
                await session.execute(
                    select(Vulnerability).where(Vulnerability.id == "GHSA-update-0001")
                )
            ).scalar_one()
            assert loaded.summary == "MODIFIED summary"
    finally:
        await redis.aclose()


async def test_sync_writes_redis_checkpoint(
    postgres_url: str, redis_url: str, _alembic_upgraded: None
) -> None:
    """After sync Redis must have osv:checkpoint:<ecosystem> = max(modified)."""
    from libs.common.clients.osv import OSVClient
    from libs.common.collector.sync import (
        CHECKPOINT_KEY_TEMPLATE,
        sync_ecosystem,
    )

    await _truncate(postgres_url)

    records = [
        {"id": "GHSA-ckpt-0001", "modified": "2024-05-01T10:00:00Z"},
        {"id": "GHSA-ckpt-0002", "modified": "2024-06-15T08:30:00Z"},
        {"id": "GHSA-ckpt-0003", "modified": "2024-04-01T00:00:00Z"},
    ]
    expected_max = datetime(2024, 6, 15, 8, 30, 0, tzinfo=UTC)
    zip_bytes = _build_ecosystem_zip(records)

    from redis.asyncio import Redis

    redis = Redis.from_url(redis_url, decode_responses=False)
    try:
        async with respx.mock() as router:
            router.get(
                "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
            ).mock(return_value=Response(200, content=zip_bytes))

            async with OSVClient() as client:
                async for session in _fresh_session(postgres_url):
                    await sync_ecosystem(session, redis, client, "PyPI")

        raw = await redis.get(CHECKPOINT_KEY_TEMPLATE.format(ecosystem="PyPI"))
        assert raw is not None
        decoded = raw.decode() if isinstance(raw, bytes) else raw
        # Parse back and compare as a datetime to be format-independent.
        assert datetime.fromisoformat(decoded) == expected_max
    finally:
        await redis.aclose()


async def test_sync_respects_max_records(
    postgres_url: str, redis_url: str, _alembic_upgraded: None
) -> None:
    """max_records=3 -> exactly 3 out of 5 are processed."""
    from sqlalchemy import func, select

    from libs.common.clients.osv import OSVClient
    from libs.common.collector.sync import sync_ecosystem
    from libs.common.db.models import Vulnerability

    await _truncate(postgres_url)

    records = _sample_records(5)
    zip_bytes = _build_ecosystem_zip(records)

    from redis.asyncio import Redis

    redis = Redis.from_url(redis_url, decode_responses=False)
    try:
        async with respx.mock() as router:
            router.get(
                "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
            ).mock(return_value=Response(200, content=zip_bytes))

            async with OSVClient() as client:
                async for session in _fresh_session(postgres_url):
                    stats = await sync_ecosystem(
                        session, redis, client, "PyPI", max_records=3
                    )

        assert stats.new == 3
        assert stats.updated == 0
        assert stats.unchanged == 0
        assert stats.errors == 0

        async for session in _fresh_session(postgres_url):
            cnt_vuln = (
                await session.execute(select(func.count()).select_from(Vulnerability))
            ).scalar_one()
            assert cnt_vuln == 3
    finally:
        await redis.aclose()
