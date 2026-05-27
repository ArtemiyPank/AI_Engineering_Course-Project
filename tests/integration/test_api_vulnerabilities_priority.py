"""Integration tests for priority sorting and priority fields in the detail response.

Brings up Postgres via testcontainers, runs alembic upgrade head, seeds
several vulnerabilities with different priority_scores and checks:

* ``GET /v1/vulnerabilities?order_by=priority`` — DESC by score, NULL at the end.
* ``GET /v1/vulnerabilities/{id}`` — the response contains ``priority_scores``.
"""
from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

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


@pytest.fixture()
def test_engine(postgres_url: str, _alembic_upgraded: None):
    from sqlalchemy.ext.asyncio import create_async_engine
    from sqlalchemy.pool import NullPool

    engine = create_async_engine(postgres_url, future=True, poolclass=NullPool)
    yield engine
    asyncio.run(engine.dispose())


@pytest.fixture()
def test_sessionmaker(test_engine):
    from sqlalchemy.ext.asyncio import async_sessionmaker

    return async_sessionmaker(test_engine, expire_on_commit=False)


@pytest.fixture()
def app_with_db(test_sessionmaker):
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


async def _wipe(test_sessionmaker) -> None:
    from sqlalchemy import delete

    from libs.common.db.models import Vulnerability

    async with test_sessionmaker() as session:
        await session.execute(delete(Vulnerability))
        await session.commit()


@pytest.fixture()
def clean_db(test_sessionmaker):
    asyncio.run(_wipe(test_sessionmaker))
    yield


async def _seed_three(test_sessionmaker) -> None:
    from libs.common.db.models import PriorityScore, Vulnerability

    now = datetime.now(UTC)
    async with test_sessionmaker() as session:
        a = Vulnerability(id="GHSA-a-aaaa-aaaa", aliases=[], modified_at=now, raw={"id": "a"})
        b = Vulnerability(id="GHSA-b-bbbb-bbbb", aliases=[], modified_at=now, raw={"id": "b"})
        c = Vulnerability(id="GHSA-c-cccc-cccc", aliases=[], modified_at=now, raw={"id": "c"})
        a.priority_scores.append(
            PriorityScore(computed_by="rule", score=3.2, factors={"base_cvss": 3.0})
        )
        b.priority_scores.append(
            PriorityScore(computed_by="rule", score=9.5, factors={"base_cvss": 9.0})
        )
        # c — no priority_score (must go at the end with NULLS LAST)
        session.add_all([a, b, c])
        await session.commit()


def test_list_sorted_by_priority_desc_nulls_last(
    client: TestClient, test_sessionmaker, clean_db
) -> None:
    asyncio.run(_seed_three(test_sessionmaker))

    response = client.get("/v1/vulnerabilities", params={"order_by": "priority"})
    assert response.status_code == 200
    payload = response.json()
    ids = [item["id"] for item in payload["items"]]
    assert ids[0] == "GHSA-b-bbbb-bbbb"  # 9.5
    assert ids[1] == "GHSA-a-aaaa-aaaa"  # 3.2
    assert ids[2] == "GHSA-c-cccc-cccc"  # null
    # Items are enriched with priority_score
    assert payload["items"][0]["priority_score"] == 9.5
    assert payload["items"][2]["priority_score"] is None
    assert payload["order_by"] == "priority"
    assert payload["provider"] == "rule"


def test_list_sorted_by_modified_at(
    client: TestClient, test_sessionmaker, clean_db
) -> None:
    """order_by=modified_at — legacy mode, sorts by date."""
    asyncio.run(_seed_three(test_sessionmaker))

    response = client.get("/v1/vulnerabilities", params={"order_by": "modified_at"})
    assert response.status_code == 200
    payload = response.json()
    assert payload["order_by"] == "modified_at"
    # all three must be in the response
    assert payload["total"] == 3


def test_detail_returns_priority_scores(
    client: TestClient, test_sessionmaker, clean_db
) -> None:
    from libs.common.db.models import PriorityScore, Vulnerability

    now = datetime.now(UTC)

    async def _seed():
        async with test_sessionmaker() as session:
            v = Vulnerability(
                id="GHSA-detail-prio", aliases=[], modified_at=now, raw={"id": "x"}
            )
            v.priority_scores.append(
                PriorityScore(
                    computed_by="rule",
                    score=5.5,
                    factors={"base_cvss": 5.0},
                    reasoning="rule reasoning",
                )
            )
            v.priority_scores.append(
                PriorityScore(
                    computed_by="ai",
                    score=7.2,
                    factors={"model": "claude"},
                    reasoning="ai reasoning",
                )
            )
            session.add(v)
            await session.commit()

    asyncio.run(_seed())

    response = client.get("/v1/vulnerabilities/GHSA-detail-prio")
    assert response.status_code == 200
    payload = response.json()
    scores = {ps["computed_by"]: ps for ps in payload["priority_scores"]}
    assert set(scores) == {"rule", "ai"}
    assert scores["rule"]["score"] == 5.5
    assert scores["ai"]["score"] == 7.2
    assert scores["rule"]["reasoning"] == "rule reasoning"
