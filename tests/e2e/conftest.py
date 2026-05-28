"""Fixtures for end-to-end tests of the Vulnerability Analyzer Platform.

What is brought up for real (via :mod:`testcontainers`):

* **Postgres 16** — the production schema, set up via
  ``alembic upgrade head``. Used both by api_gateway (via an overridden
  ``get_session``) and by worker tasks (via the injected
  ``db_session_maker``).
* **Redis 7** — needed for the KEV cache and collector checkpoints.
  ``ctx['_redis']`` (the arq pool) is replaced with a stub so the
  e2e test does not depend on a live arq loop and control over the
  flow stays explicit.

What is mocked:

* **OSV** — via ``respx`` on the ``all.zip`` archive URL.
* **NVD / GHSA / KEV / ExploitDB** clients — we do not create them in
  ctx at all; instead, :class:`MockSource` instances with a preset
  result are injected into ``ctx['enrichment_sources']``. This is more
  reliable than mocking every HTTP call, and compatible with the real
  :func:`enrich_vulnerability`.
* **Anthropic** — via :class:`unittest.mock.AsyncMock` on
  ``ClaudePriorityProvider._client.messages.create``.
* **Trivy** — :class:`TrivyRunner` is replaced with a ``MagicMock`` with
  ``scan_fs = AsyncMock(return_value=TrivyReport)``.

The ``@pytest.mark.e2e`` marker: the tests in this package are NOT run by default.
Run with: ``pytest -m e2e -v``. Without docker — silent skip.
"""
from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio

PROJECT_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# Containers + alembic.
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def postgres_url() -> Iterator[str]:
    """Postgres 16 via testcontainers -> async DSN.

    Scope ``module``: one container per E2E test module — PG startup
    takes a few seconds, but we pay that cost once.
    """
    try:
        from testcontainers.postgres import PostgresContainer
    except Exception as exc:  # pragma: no cover - testcontainers is always present in dev
        pytest.skip(f"testcontainers not available: {exc}")

    try:
        container = PostgresContainer("postgres:16-alpine")
        container.start()
    except Exception as exc:
        pytest.skip(f"docker/postgres container unavailable: {exc}")

    try:
        raw_url = container.get_connection_url()
        async_url = raw_url.replace(
            "postgresql+psycopg2", "postgresql+asyncpg"
        ).replace("postgresql://", "postgresql+asyncpg://")
        yield async_url
    finally:
        container.stop()


@pytest.fixture(scope="module")
def redis_url() -> Iterator[str]:
    """Redis 7 via testcontainers -> ``redis://host:port/0``."""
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
    """Run ``alembic upgrade head`` on the fresh container."""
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
# Combined stack.
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Stack:
    """Ready-to-use E2E test infrastructure: Postgres and Redis URLs.

    ``pg_url`` has already been migrated by alembic (migrations 0001-0004).
    """

    pg_url: str
    redis_url: str


@pytest.fixture(scope="module")
def pg_redis_stack(
    postgres_url: str,
    redis_url: str,
    _alembic_upgraded: None,
) -> Stack:
    """Combined fixture — Postgres + Redis + alembic head.

    Returns :class:`Stack` (rather than a tuple) so it is convenient to
    refer to fields by name.
    """
    return Stack(pg_url=postgres_url, redis_url=redis_url)


# ---------------------------------------------------------------------------
# Truncate helper (used explicitly at the start of a test — we do not clean
# between tests so a test can observe accumulated effects in one flow).
# ---------------------------------------------------------------------------
async def _truncate_all(pg_url: str) -> None:
    """Clear all platform tables (RESTART IDENTITY CASCADE).

    A safe helper — used at the start of the main e2e test so it starts
    with an empty DB even if other tests in the module left something behind.
    """
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    engine = create_async_engine(pg_url, future=True)
    try:
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "TRUNCATE "
                    "exposure_findings, project_dependencies, projects, "
                    "priority_scores, kev_flags, cvss_scores, "
                    "vulnerability_sources, vulnerability_history, vulnerabilities "
                    "RESTART IDENTITY CASCADE"
                )
            )
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# Session helper.
# ---------------------------------------------------------------------------
async def fresh_session(pg_url: str) -> AsyncIterator:
    """New sessionmaker bound to ``pg_url`` (per-call dispose).

    Usage::

        async for session in fresh_session(stack.pg_url):
            ...
    """
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    engine = create_async_engine(pg_url, future=True)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with maker() as session:
            yield session
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# FastAPI app client (httpx.AsyncClient) on top of testcontainers DB.
# ---------------------------------------------------------------------------
@pytest_asyncio.fixture()
async def app_client(pg_redis_stack: Stack) -> AsyncIterator:
    """FastAPI api_gateway app, wrapped in ``httpx.AsyncClient``.

    * The ``get_session`` dependency is overridden to the test sessionmaker
      (``NullPool`` — every request asynchronously opens a new connection,
      which is compatible with how ``httpx.ASGITransport`` shares the loop).
    * The application lifespan is disabled — we do not need a real arq
      pool; the sync/scan endpoints that need it are not invoked from E2E.
    """
    import httpx
    from httpx import ASGITransport
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import NullPool

    from libs.common.db.session import get_session
    from services.api_gateway.app.main import make_app

    engine = create_async_engine(pg_redis_stack.pg_url, future=True, poolclass=NullPool)
    maker = async_sessionmaker(engine, expire_on_commit=False)

    app = make_app()
    # Disable lifespan: do not try to create an arq pool.
    app.router.lifespan_context = None

    async def _override_get_session() -> AsyncIterator:
        async with maker() as session:
            yield session

    app.dependency_overrides[get_session] = _override_get_session
    try:
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            yield client
    finally:
        app.dependency_overrides.clear()
        await engine.dispose()


# ---------------------------------------------------------------------------
# Stubs / mocks.
# ---------------------------------------------------------------------------
class StubArqPool:
    """Minimal stub arq pool — records enqueue calls.

    The worker tasks in :mod:`services.worker.main` take the pool from
    ``ctx['_redis']`` and call ``await pool.enqueue_job(name, *args, **kwargs)``.
    In E2E we do not need a real arq loop — we only need to make sure that
    jobs are enqueued (and then call them manually for control).
    """

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple, dict]] = []

    async def enqueue_job(self, name: str, *args, **kwargs):
        """Record the call and return a simple ``MagicMock`` job."""
        self.calls.append((name, tuple(args), dict(kwargs)))
        job = MagicMock()
        job.job_id = f"stub-{name}-{len(self.calls)}"
        return job


def make_mock_source(name: str, result):
    """Construct an ``EnrichmentSource``-protocol-compatible MagicMock.

    Used by E2E tests instead of the real NVD/GHSA/KEV/ExploitDB
    sources: returns a preset ``SourceResult | None`` from ``fetch``.
    """
    src = MagicMock()
    src.name = name
    src.fetch = AsyncMock(return_value=result)
    return src


__all__ = [
    "Stack",
    "StubArqPool",
    "app_client",
    "fresh_session",
    "make_mock_source",
    "pg_redis_stack",
    "postgres_url",
    "redis_url",
]
