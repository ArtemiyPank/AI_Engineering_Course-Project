"""Integration tests for Phase 4 models (Project / ProjectDependency / ExposureFinding).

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
async def test_exposure_tables_exist_after_upgrade(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """After alembic upgrade head all three new tables exist."""
    from sqlalchemy import text

    async for session in _fresh_session(postgres_url):
        result = await session.execute(
            text(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public'"
            )
        )
        tables = {row[0] for row in result.all()}
        assert {"projects", "project_dependencies", "exposure_findings"}.issubset(tables)


async def test_insert_project_dependency_finding(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """Insert project + dependency + finding with proper FKs."""
    from datetime import UTC, datetime

    from sqlalchemy import select

    models = importlib.import_module("libs.common.db.models")
    Vulnerability = models.Vulnerability
    Project = models.Project
    ProjectDependency = models.ProjectDependency
    ExposureFinding = models.ExposureFinding

    async for session in _fresh_session(postgres_url):
        v = Vulnerability(
            id="CVE-2026-4001",
            modified_at=datetime.now(UTC),
            raw={"id": "CVE-2026-4001"},
        )
        session.add(v)
        await session.commit()

        proj = Project(
            name="demo-app-4001",
            source_type="local",
            location="/workspace/demo-app-4001",
        )
        session.add(proj)
        await session.commit()

        dep = ProjectDependency(
            project_id=proj.id,
            ecosystem="PyPI",
            package="requests",
            version="2.31.0",
            manifest_path="requirements.txt",
        )
        session.add(dep)
        await session.commit()

        finding = ExposureFinding(
            project_id=proj.id,
            vuln_id="CVE-2026-4001",
            dependency_id=dep.id,
        )
        session.add(finding)
        await session.commit()

        rows = (
            await session.execute(
                select(ExposureFinding).where(ExposureFinding.project_id == proj.id)
            )
        ).scalars().all()
        assert len(rows) == 1
        assert rows[0].vuln_id == "CVE-2026-4001"
        assert rows[0].dependency_id == dep.id
        assert rows[0].status == "open"

        # cleanup (cascade removes dependencies and findings).
        await session.delete(proj)
        await session.delete(v)
        await session.commit()


async def test_cascade_delete_project_removes_dependencies_and_findings(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """Deleting a project cascades to dependencies and findings."""
    from datetime import UTC, datetime

    from sqlalchemy import func, select

    models = importlib.import_module("libs.common.db.models")
    Vulnerability = models.Vulnerability
    Project = models.Project
    ProjectDependency = models.ProjectDependency
    ExposureFinding = models.ExposureFinding

    async for session in _fresh_session(postgres_url):
        v = Vulnerability(
            id="CVE-2026-4002",
            modified_at=datetime.now(UTC),
            raw={"id": "CVE-2026-4002"},
        )
        session.add(v)

        proj = Project(
            name="demo-app-4002",
            source_type="git",
            location="https://example.com/repo.git",
        )
        proj.dependencies.append(
            ProjectDependency(
                ecosystem="npm",
                package="lodash",
                version="4.17.21",
                manifest_path="package.json",
            )
        )
        session.add(proj)
        await session.commit()

        proj.findings.append(
            ExposureFinding(vuln_id="CVE-2026-4002", dependency_id=proj.dependencies[0].id)
        )
        await session.commit()

        cnt_deps = (
            await session.execute(
                select(func.count())
                .select_from(ProjectDependency)
                .where(ProjectDependency.project_id == proj.id)
            )
        ).scalar_one()
        cnt_find = (
            await session.execute(
                select(func.count())
                .select_from(ExposureFinding)
                .where(ExposureFinding.project_id == proj.id)
            )
        ).scalar_one()
        assert cnt_deps == 1
        assert cnt_find == 1

        proj_id = proj.id
        await session.delete(proj)
        await session.commit()

        cnt_deps_after = (
            await session.execute(
                select(func.count())
                .select_from(ProjectDependency)
                .where(ProjectDependency.project_id == proj_id)
            )
        ).scalar_one()
        cnt_find_after = (
            await session.execute(
                select(func.count())
                .select_from(ExposureFinding)
                .where(ExposureFinding.project_id == proj_id)
            )
        ).scalar_one()
        assert cnt_deps_after == 0
        assert cnt_find_after == 0

        # cleanup
        await session.delete(v)
        await session.commit()


async def test_cascade_delete_vulnerability_removes_findings(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """Deleting a vulnerability cascades to the related findings."""
    from datetime import UTC, datetime

    from sqlalchemy import func, select

    models = importlib.import_module("libs.common.db.models")
    Vulnerability = models.Vulnerability
    Project = models.Project
    ExposureFinding = models.ExposureFinding

    async for session in _fresh_session(postgres_url):
        v = Vulnerability(
            id="CVE-2026-4003",
            modified_at=datetime.now(UTC),
            raw={"id": "CVE-2026-4003"},
        )
        proj = Project(
            name="demo-app-4003",
            source_type="local",
            location="/workspace/demo-app-4003",
        )
        session.add(v)
        session.add(proj)
        await session.commit()

        session.add(
            ExposureFinding(project_id=proj.id, vuln_id="CVE-2026-4003")
        )
        await session.commit()

        cnt = (
            await session.execute(
                select(func.count())
                .select_from(ExposureFinding)
                .where(ExposureFinding.vuln_id == "CVE-2026-4003")
            )
        ).scalar_one()
        assert cnt == 1

        await session.delete(v)
        await session.commit()

        cnt_after = (
            await session.execute(
                select(func.count())
                .select_from(ExposureFinding)
                .where(ExposureFinding.vuln_id == "CVE-2026-4003")
            )
        ).scalar_one()
        assert cnt_after == 0

        # cleanup
        await session.delete(proj)
        await session.commit()


async def test_delete_dependency_sets_finding_dependency_id_null(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """ondelete=SET NULL on finding.dependency_id when a dependency is removed."""
    from datetime import UTC, datetime

    from sqlalchemy import select

    models = importlib.import_module("libs.common.db.models")
    Vulnerability = models.Vulnerability
    Project = models.Project
    ProjectDependency = models.ProjectDependency
    ExposureFinding = models.ExposureFinding

    async for session in _fresh_session(postgres_url):
        v = Vulnerability(
            id="CVE-2026-4004",
            modified_at=datetime.now(UTC),
            raw={"id": "CVE-2026-4004"},
        )
        proj = Project(
            name="demo-app-4004",
            source_type="local",
            location="/workspace/demo-app-4004",
        )
        session.add(v)
        session.add(proj)
        await session.commit()

        dep = ProjectDependency(
            project_id=proj.id,
            ecosystem="PyPI",
            package="urllib3",
            version="1.26.0",
            manifest_path="requirements.txt",
        )
        session.add(dep)
        await session.commit()

        finding = ExposureFinding(
            project_id=proj.id,
            vuln_id="CVE-2026-4004",
            dependency_id=dep.id,
        )
        session.add(finding)
        await session.commit()
        finding_id = finding.id

    # New session — delete the dependency directly via SQL so the ondelete
    # trigger fires at the DB level.
    async for session in _fresh_session(postgres_url):
        from sqlalchemy import delete

        await session.execute(
            delete(ProjectDependency).where(ProjectDependency.package == "urllib3")
        )
        await session.commit()

    async for session in _fresh_session(postgres_url):
        loaded = (
            await session.execute(
                select(ExposureFinding).where(ExposureFinding.id == finding_id)
            )
        ).scalar_one()
        assert loaded.dependency_id is None

        # cleanup
        await session.execute(
            delete(ExposureFinding).where(ExposureFinding.id == finding_id)
        )
        await session.execute(
            delete(Project).where(Project.name == "demo-app-4004")
        )
        await session.execute(
            delete(Vulnerability).where(Vulnerability.id == "CVE-2026-4004")
        )
        await session.commit()


async def test_project_dependency_unique_constraint(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """UNIQUE on (project_id, ecosystem, package, version, manifest_path)."""
    from sqlalchemy.exc import IntegrityError

    models = importlib.import_module("libs.common.db.models")
    Project = models.Project
    ProjectDependency = models.ProjectDependency

    async for session in _fresh_session(postgres_url):
        proj = Project(
            name="demo-app-4005",
            source_type="local",
            location="/workspace/demo-app-4005",
        )
        session.add(proj)
        await session.commit()

        session.add(
            ProjectDependency(
                project_id=proj.id,
                ecosystem="PyPI",
                package="flask",
                version="2.0.0",
                manifest_path="requirements.txt",
            )
        )
        await session.commit()
        proj_id = proj.id

    async for session in _fresh_session(postgres_url):
        session.add(
            ProjectDependency(
                project_id=proj_id,
                ecosystem="PyPI",
                package="flask",
                version="2.0.0",
                manifest_path="requirements.txt",
            )
        )
        with pytest.raises(IntegrityError):
            await session.commit()
        await session.rollback()

    # cleanup
    async for session in _fresh_session(postgres_url):
        from sqlalchemy import delete

        await session.execute(delete(Project).where(Project.name == "demo-app-4005"))
        await session.commit()


async def test_project_name_unique(
    postgres_url: str, _alembic_upgraded: None
) -> None:
    """UNIQUE on the projects.name."""
    from sqlalchemy.exc import IntegrityError

    models = importlib.import_module("libs.common.db.models")
    Project = models.Project

    async for session in _fresh_session(postgres_url):
        session.add(
            Project(
                name="demo-app-4006",
                source_type="local",
                location="/workspace/demo-app-4006",
            )
        )
        await session.commit()

    async for session in _fresh_session(postgres_url):
        session.add(
            Project(
                name="demo-app-4006",
                source_type="git",
                location="https://example.com/repo.git",
            )
        )
        with pytest.raises(IntegrityError):
            await session.commit()
        await session.rollback()

    # cleanup
    async for session in _fresh_session(postgres_url):
        from sqlalchemy import delete

        await session.execute(delete(Project).where(Project.name == "demo-app-4006"))
        await session.commit()
