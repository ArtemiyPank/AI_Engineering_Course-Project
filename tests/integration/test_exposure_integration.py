"""Integration tests for the exposure pipeline.

Uses:

* A Postgres container (testcontainers) + alembic upgrade head;
* A mocked TrivyRunner — returns a fixture TrivyReport.

Full path: register_project (with a local directory) -> analyze_project ->
verify that project_dependencies and exposure_findings appeared in the DB,
and stub Vulnerability rows were created for unknown vulnerabilities.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

pytestmark = pytest.mark.integration

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_REPORT = PROJECT_ROOT / "tests" / "fixtures" / "trivy_sample_report.json"


# ---------------------------------------------------------------------------
# Postgres container + alembic upgrade head.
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
        async_url = raw_url.replace(
            "postgresql+psycopg2", "postgresql+asyncpg"
        ).replace("postgresql://", "postgresql+asyncpg://")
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


# ---------------------------------------------------------------------------
# Session helper.
# ---------------------------------------------------------------------------
async def _fresh_session(postgres_url: str) -> AsyncIterator:
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    engine = create_async_engine(postgres_url, future=True)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with maker() as session:
            yield session
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# Test: full pipeline.
# ---------------------------------------------------------------------------
async def test_full_exposure_pipeline(
    tmp_path: Path,
    postgres_url: str,
    _alembic_upgraded: None,
) -> None:
    """register_project -> analyze_project -> assert on the DB.

    TrivyRunner is mocked with a fixture report so we do not pull a real
    trivy binary into the test loop.
    """
    from sqlalchemy import func, select

    from libs.common.db.models import (
        ExposureFinding,
        Project,
        ProjectDependency,
        Vulnerability,
    )
    from libs.common.exposure import (
        ProjectRegistration,
        analyze_project,
        register_project,
    )
    from libs.common.schemas.trivy import TrivyReport

    workspace_root = tmp_path / "ws"
    workspace_root.mkdir()

    # Local source — an empty directory, Trivy is mocked anyway.
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "package.json").write_text("{}")

    report_payload = json.loads(FIXTURE_REPORT.read_text(encoding="utf-8"))
    report = TrivyReport.model_validate(report_payload)

    runner = MagicMock()
    runner.scan_fs = AsyncMock(return_value=report)

    async for session in _fresh_session(postgres_url):
        proj = await register_project(
            session,
            ProjectRegistration(
                name="exposure-pipeline-1",
                source_type="local",
                location=str(src_dir),
            ),
            workspace_root,
        )
        proj_id = proj.id
        assert proj.workspace_path == str(workspace_root / "exposure-pipeline-1")

        # Simulate an "already prepared" workspace — analyze_project just
        # reads workspace_path.
        stats = await analyze_project(session, runner, proj)

    # Verify DB contents from a separate session.
    async for session in _fresh_session(postgres_url):
        deps = (
            await session.execute(
                select(ProjectDependency).where(
                    ProjectDependency.project_id == proj_id
                )
            )
        ).scalars().all()
        # The fixture has 3 packages.
        assert len(deps) == 3
        names = {d.package for d in deps}
        assert names == {"lodash", "express", "requests"}

        findings = (
            await session.execute(
                select(ExposureFinding).where(
                    ExposureFinding.project_id == proj_id
                )
            )
        ).scalars().all()
        assert len(findings) == 2
        vuln_ids = {f.vuln_id for f in findings}
        assert vuln_ids == {"CVE-2019-10744", "CVE-2018-18074"}

        # stub vulnerabilities have been created.
        for vid in vuln_ids:
            v = await session.get(Vulnerability, vid)
            assert v is not None
            assert v.raw["source"] == "trivy"

        # last_scanned_at is set.
        proj_row = await session.get(Project, proj_id)
        assert proj_row is not None
        assert proj_row.last_scanned_at is not None

    # stats matches the DB.
    assert stats.packages_seen == 3
    assert stats.vulns_referenced == 2
    assert stats.vulns_unknown == 2
    assert stats.findings_new == 2
    assert stats.findings_existing == 0

    # Repeated analyze — idempotency: no new deps, no new findings.
    async for session in _fresh_session(postgres_url):
        proj_row = await session.get(Project, proj_id)
        stats2 = await analyze_project(session, runner, proj_row)

    async for session in _fresh_session(postgres_url):
        deps_after = (
            await session.execute(
                select(func.count())
                .select_from(ProjectDependency)
                .where(ProjectDependency.project_id == proj_id)
            )
        ).scalar_one()
        find_after = (
            await session.execute(
                select(func.count())
                .select_from(ExposureFinding)
                .where(ExposureFinding.project_id == proj_id)
            )
        ).scalar_one()

    assert deps_after == 3
    assert find_after == 2
    assert stats2.findings_new == 0
    assert stats2.findings_existing == 2
    assert stats2.vulns_unknown == 0  # vulnerabilities were already created in the first pass

    # cleanup
    async for session in _fresh_session(postgres_url):
        from sqlalchemy import delete

        await session.execute(
            delete(Vulnerability).where(
                Vulnerability.id.in_(["CVE-2019-10744", "CVE-2018-18074"])
            )
        )
        await session.execute(delete(Project).where(Project.id == proj_id))
        await session.commit()
