"""Integration test for the arq task ``pull_osv``.

We call it directly (without the arq runtime) with substituted resources
in ctx. Postgres + Redis are brought up via testcontainers.
"""
from __future__ import annotations

import asyncio
import contextlib
import io
import json
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest
import respx
from httpx import Response

pytestmark = pytest.mark.integration

PROJECT_ROOT = Path(__file__).resolve().parents[2]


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


def _build_zip(records: list[dict]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rec in records:
            zf.writestr(f"{rec['id']}.json", json.dumps(rec))
    return buf.getvalue()


async def test_pull_osv_returns_stats_dict(
    postgres_url: str, redis_url: str, _alembic_upgraded: None
) -> None:
    """pull_osv(ctx, ecosystem) returns a dict with stat fields new/updated/unchanged/errors."""
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import (
        async_sessionmaker,
        create_async_engine,
    )

    # Empty DB.
    engine = create_async_engine(postgres_url, future=True)
    async with engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE vulnerabilities, vulnerability_history, "
                "vulnerability_sources RESTART IDENTITY CASCADE"
            )
        )

    maker = async_sessionmaker(engine, expire_on_commit=False)

    from redis.asyncio import Redis

    from libs.common.clients.osv import OSVClient
    from services.worker.main import pull_osv

    redis = Redis.from_url(redis_url, decode_responses=False)
    records = [
        {"id": "GHSA-worker-0001", "modified": "2024-05-01T10:00:00Z"},
        {"id": "GHSA-worker-0002", "modified": "2024-05-02T10:00:00Z"},
    ]
    zip_bytes = _build_zip(records)

    try:
        async with respx.mock() as router:
            router.get(
                "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
            ).mock(return_value=Response(200, content=zip_bytes))

            async with OSVClient() as osv_client:
                ctx: dict = {
                    "db_session_maker": maker,
                    "redis": redis,
                    "osv_client": osv_client,
                }
                result = await pull_osv(ctx, ecosystem="PyPI")

        assert isinstance(result, dict)
        assert set(result.keys()) == {"new", "updated", "unchanged", "errors"}
        assert result["new"] == 2
        assert result["updated"] == 0
        assert result["unchanged"] == 0
        assert result["errors"] == 0
    finally:
        await redis.aclose()
        await engine.dispose()
