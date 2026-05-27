"""Integration tests for api_gateway ``/v1/vulnerabilities`` endpoints.

Brings up Postgres via testcontainers, runs alembic upgrade head,
overrides the ``get_session`` dependency to a fresh sessionmaker bound
to the container engine, and runs real HTTP requests through TestClient.

The ``integration`` marker is required — without docker the tests skip,
but still collect under pytest (important for CI without docker).
"""
from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

pytestmark = pytest.mark.integration

PROJECT_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# Fixtures.
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def postgres_url() -> Iterator[str]:
    """PostgresContainer -> async DSN. If docker is unavailable — skip the module."""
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
        async_url = raw_url.replace("postgresql+psycopg2", "postgresql+asyncpg").replace(
            "postgresql://", "postgresql+asyncpg://"
        )
        yield async_url
    finally:
        container.stop()


@pytest.fixture(scope="module")
def _alembic_upgraded(postgres_url: str) -> Iterator[None]:
    """Run alembic upgrade head over the fresh container."""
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


@pytest.fixture()
def test_engine(postgres_url: str, _alembic_upgraded: None):
    """Async engine per test.

    A per-test scope + ``NullPool`` are needed because TestClient brings up
    its own event-loop on every request via anyio.from_thread, and ``asyncpg``
    strictly binds connections to the loop in which they were opened.
    NullPool guarantees that a connection is always opened in the current
    loop and closed immediately after use.
    """
    from sqlalchemy.ext.asyncio import create_async_engine
    from sqlalchemy.pool import NullPool

    engine = create_async_engine(postgres_url, future=True, poolclass=NullPool)
    yield engine
    asyncio.run(engine.dispose())


@pytest.fixture()
def test_sessionmaker(test_engine):
    """Sessionmaker bound to ``test_engine`` (expire_on_commit=False)."""
    from sqlalchemy.ext.asyncio import async_sessionmaker

    return async_sessionmaker(test_engine, expire_on_commit=False)


@pytest.fixture()
def app_with_db(test_sessionmaker):
    """FastAPI app with the ``get_session`` dependency overridden to the test sessionmaker.

    We disable lifespan (we do not need a real arq pool here) so that
    TestClient as a context manager does not try to reach Redis.
    The ``/v1/vulnerabilities`` and ``/healthz`` tests do not depend on arq.
    """
    from libs.common.db.session import get_session
    from services.api_gateway.app.main import make_app

    app = make_app()
    app.router.lifespan_context = None

    async def _override_get_session() -> AsyncIterator:
        async with test_sessionmaker() as session:
            yield session

    app.dependency_overrides[get_session] = _override_get_session
    try:
        yield app
    finally:
        app.dependency_overrides.clear()


@pytest.fixture()
def client(app_with_db) -> TestClient:
    return TestClient(app_with_db)


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------
async def _wipe_vulns(test_sessionmaker) -> None:
    """Clear vulnerabilities (children are removed by cascade)."""
    from sqlalchemy import delete

    from libs.common.db.models import Vulnerability

    async with test_sessionmaker() as session:
        await session.execute(delete(Vulnerability))
        await session.commit()


async def _insert_vulns(test_sessionmaker, vulns) -> None:
    async with test_sessionmaker() as session:
        for v in vulns:
            session.add(v)
        await session.commit()


@pytest.fixture()
def clean_db(test_sessionmaker):
    """Before every test guarantees an empty vulnerabilities table."""
    asyncio.run(_wipe_vulns(test_sessionmaker))
    yield


# ---------------------------------------------------------------------------
# Tests.
# ---------------------------------------------------------------------------
def test_list_returns_empty_when_no_vulns(client: TestClient, clean_db) -> None:
    response = client.get("/v1/vulnerabilities")
    assert response.status_code == 200
    payload = response.json()
    assert payload["items"] == []
    assert payload["total"] == 0
    assert payload["limit"] == 50
    assert payload["offset"] == 0


def test_list_paginates_results(client: TestClient, test_sessionmaker, clean_db) -> None:
    from libs.common.db.models import Vulnerability

    base_modified = datetime.now(UTC)
    vulns = [
        Vulnerability(
            id=f"GHSA-page-{i:04d}",
            aliases=[f"CVE-2026-{i:04d}"],
            summary=f"summary {i}",
            modified_at=base_modified - timedelta(minutes=i),
            raw={"id": f"GHSA-page-{i:04d}"},
        )
        for i in range(3)
    ]
    asyncio.run(_insert_vulns(test_sessionmaker, vulns))

    response = client.get("/v1/vulnerabilities", params={"limit": 2})
    assert response.status_code == 200
    payload = response.json()
    assert payload["total"] == 3
    assert payload["limit"] == 2
    assert payload["offset"] == 0
    assert len(payload["items"]) == 2
    # Sort by modified_at DESC: i=0 (most recent) comes first.
    assert payload["items"][0]["id"] == "GHSA-page-0000"
    assert payload["items"][1]["id"] == "GHSA-page-0001"


def test_list_search_filters_by_id_or_summary(
    client: TestClient, test_sessionmaker, clean_db
) -> None:
    from libs.common.db.models import Vulnerability

    now = datetime.now(UTC)
    vulns = [
        Vulnerability(
            id="GHSA-foo-1111",
            aliases=[],
            summary="totally unrelated",
            modified_at=now,
            raw={"id": "GHSA-foo-1111"},
        ),
        Vulnerability(
            id="GHSA-bar-2222",
            aliases=[],
            summary="contains foo as substring",
            modified_at=now,
            raw={"id": "GHSA-bar-2222"},
        ),
        Vulnerability(
            id="GHSA-baz-3333",
            aliases=[],
            summary="completely different",
            modified_at=now,
            raw={"id": "GHSA-baz-3333"},
        ),
    ]
    asyncio.run(_insert_vulns(test_sessionmaker, vulns))

    response = client.get("/v1/vulnerabilities", params={"search": "foo"})
    assert response.status_code == 200
    payload = response.json()
    assert payload["total"] == 2
    ids = {item["id"] for item in payload["items"]}
    assert ids == {"GHSA-foo-1111", "GHSA-bar-2222"}


def test_get_detail_returns_aggregates(
    client: TestClient, test_sessionmaker, clean_db
) -> None:
    from libs.common.db.models import (
        Vulnerability,
        VulnerabilityHistory,
        VulnerabilitySource,
    )

    now = datetime.now(UTC)
    vuln = Vulnerability(
        id="GHSA-detail-0001",
        aliases=["CVE-2026-9999"],
        summary="detail test",
        details="long description here",
        severity_raw="CVSS:3.1/AV:N",
        modified_at=now,
        raw={"id": "GHSA-detail-0001", "schema_version": "1.6.0"},
    )
    vuln.history.append(
        VulnerabilityHistory(snapshot={"rev": 1}, content_hash="a" * 64)
    )
    vuln.history.append(
        VulnerabilityHistory(snapshot={"rev": 2}, content_hash="b" * 64)
    )
    vuln.sources.append(VulnerabilitySource(source="osv", raw={"src": "osv"}))
    vuln.sources.append(VulnerabilitySource(source="nvd", raw={"src": "nvd"}))
    asyncio.run(_insert_vulns(test_sessionmaker, [vuln]))

    response = client.get("/v1/vulnerabilities/GHSA-detail-0001")
    assert response.status_code == 200
    payload = response.json()

    assert payload["id"] == "GHSA-detail-0001"
    assert payload["aliases"] == ["CVE-2026-9999"]
    assert payload["summary"] == "detail test"
    assert payload["details"] == "long description here"
    assert payload["severity_raw"] == "CVSS:3.1/AV:N"
    assert payload["raw"] == {"id": "GHSA-detail-0001", "schema_version": "1.6.0"}
    assert payload["history_count"] == 2
    assert sorted(payload["sources"]) == ["nvd", "osv"]


def test_get_detail_missing_returns_404(client: TestClient, clean_db) -> None:
    response = client.get("/v1/vulnerabilities/GHSA-does-not-exist")
    assert response.status_code == 404
    assert "not found" in response.json()["detail"].lower()


def test_healthz_still_works(client: TestClient) -> None:
    """Regression: wiring the routers does not break the base /healthz."""
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["service"] == "api_gateway"
