"""Unit tests for the ``/v1/projects/...`` endpoints without a real DB or Redis.

The DB session is overridden via ``app.dependency_overrides``, as is the arq pool.
"""
from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from libs.common.db.session import get_session
from services.api_gateway.app.main import make_app
from services.api_gateway.app.routers.sync import get_arq_pool


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------
def _make_project(
    project_id: int = 1,
    name: str = "demo-app",
    source_type: str = "git",
    location: str = "https://example.com/repo.git",
    workspace_path: str | None = "/workspace/demo-app",
    created_at: datetime | None = None,
    last_scanned_at: datetime | None = None,
):
    return SimpleNamespace(
        id=project_id,
        name=name,
        source_type=source_type,
        location=location,
        workspace_path=workspace_path,
        created_at=created_at or datetime(2026, 5, 26, tzinfo=UTC),
        last_scanned_at=last_scanned_at,
    )


def _count_result(value: int = 0):
    """A mock result object that ``.scalar_one()`` to ``value``.

    The new ProjectRead serializer issues two count queries
    (``dependency_count`` / ``finding_count``) per project; tests that
    don't care about those numbers just route both to 0.
    """
    res = MagicMock()
    res.scalar_one = MagicMock(return_value=value)
    return res


def _session_with_get(value):
    """A session whose ``session.get`` returns the given object."""
    session = MagicMock()
    session.get = AsyncMock(return_value=value)
    # default: every execute returns a count of 0 (covers the dep/finding
    # COUNTs in ``_project_to_read``); individual tests override as needed.
    session.execute = AsyncMock(return_value=_count_result(0))
    session.commit = AsyncMock()
    session.add = MagicMock()
    session.delete = AsyncMock()
    session.refresh = AsyncMock()
    session.rollback = AsyncMock()
    return session


@pytest.fixture()
def app_no_lifespan():
    app = make_app()
    app.router.lifespan_context = None
    return app


# ---------------------------------------------------------------------------
# POST /v1/projects
# ---------------------------------------------------------------------------
def test_post_projects_creates_and_returns_201(app_no_lifespan) -> None:
    """POST /v1/projects: with no conflict — 201 and ProjectRead in the body."""
    session = _session_with_get(None)
    # register_project pre-checks for an existing project via execute ->
    # scalar_one_or_none -> None. _project_to_read then issues two more
    # execute calls and expects each to have ``.scalar_one()`` for counts.
    select_result = MagicMock()
    select_result.scalar_one_or_none = MagicMock(return_value=None)
    session.execute = AsyncMock(
        side_effect=[select_result, _count_result(0), _count_result(0)]
    )
    # session.refresh changes nothing; simulate "after commit" id+created_at being set.

    async def _refresh(obj):
        obj.id = 42
        obj.created_at = datetime(2026, 5, 26, tzinfo=UTC)

    session.refresh = AsyncMock(side_effect=_refresh)

    app_no_lifespan.dependency_overrides[get_session] = lambda: session
    try:
        client = TestClient(app_no_lifespan)
        response = client.post(
            "/v1/projects",
            json={
                "name": "demo-app",
                "source_type": "git",
                "location": "https://example.com/repo.git",
            },
        )

        assert response.status_code == 201, response.text
        body = response.json()
        assert body["name"] == "demo-app"
        assert body["source_type"] == "git"
        assert body["location"] == "https://example.com/repo.git"
        assert body["id"] == 42
        session.add.assert_called_once()
    finally:
        app_no_lifespan.dependency_overrides.clear()


def test_post_projects_conflict_returns_409(app_no_lifespan) -> None:
    existing = _make_project(name="demo-app")
    session = _session_with_get(None)
    select_result = MagicMock()
    select_result.scalar_one_or_none = MagicMock(return_value=existing)
    session.execute = AsyncMock(return_value=select_result)

    app_no_lifespan.dependency_overrides[get_session] = lambda: session
    try:
        client = TestClient(app_no_lifespan)
        response = client.post(
            "/v1/projects",
            json={
                "name": "demo-app",
                "source_type": "git",
                "location": "https://example.com/repo.git",
            },
        )
        assert response.status_code == 409
        assert "already exists" in response.json()["detail"].lower()
    finally:
        app_no_lifespan.dependency_overrides.clear()


def test_post_projects_validates_source_type(app_no_lifespan) -> None:
    """Invalid source_type -> 422 from Pydantic."""
    app_no_lifespan.dependency_overrides[get_session] = lambda: _session_with_get(None)
    try:
        client = TestClient(app_no_lifespan)
        response = client.post(
            "/v1/projects",
            json={
                "name": "demo-app",
                "source_type": "svn",
                "location": "svn://x",
            },
        )
        assert response.status_code == 422
    finally:
        app_no_lifespan.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# GET /v1/projects
# ---------------------------------------------------------------------------
def test_get_projects_returns_list(app_no_lifespan) -> None:
    proj1 = _make_project(project_id=1, name="alpha")
    proj2 = _make_project(project_id=2, name="beta", source_type="local")

    session = _session_with_get(None)

    count_result = MagicMock()
    count_result.scalar_one = MagicMock(return_value=2)
    list_result = MagicMock()
    scalars = MagicMock()
    scalars.all = MagicMock(return_value=[proj1, proj2])
    list_result.scalars = MagicMock(return_value=scalars)

    # After the list, _project_to_read issues 2 COUNT queries per project
    # (dependency_count + finding_count) → 4 extra results for 2 projects.
    session.execute = AsyncMock(
        side_effect=[
            count_result,
            list_result,
            _count_result(0), _count_result(0),  # proj1 dep+finding counts
            _count_result(0), _count_result(0),  # proj2 dep+finding counts
        ]
    )

    app_no_lifespan.dependency_overrides[get_session] = lambda: session
    try:
        client = TestClient(app_no_lifespan)
        response = client.get("/v1/projects")
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["total"] == 2
        assert len(body["items"]) == 2
        assert {it["name"] for it in body["items"]} == {"alpha", "beta"}
    finally:
        app_no_lifespan.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# GET /v1/projects/{id}
# ---------------------------------------------------------------------------
def test_get_project_returns_404_when_missing(app_no_lifespan) -> None:
    session = _session_with_get(None)
    app_no_lifespan.dependency_overrides[get_session] = lambda: session
    try:
        client = TestClient(app_no_lifespan)
        response = client.get("/v1/projects/999")
        assert response.status_code == 404
    finally:
        app_no_lifespan.dependency_overrides.clear()


def test_get_project_returns_payload_when_found(app_no_lifespan) -> None:
    proj = _make_project(project_id=1, name="demo")
    session = _session_with_get(proj)
    app_no_lifespan.dependency_overrides[get_session] = lambda: session
    try:
        client = TestClient(app_no_lifespan)
        response = client.get("/v1/projects/1")
        assert response.status_code == 200
        assert response.json()["name"] == "demo"
    finally:
        app_no_lifespan.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# DELETE /v1/projects/{id}
# ---------------------------------------------------------------------------
def test_delete_project_returns_204(app_no_lifespan, tmp_path, monkeypatch) -> None:
    """DELETE: 204 even when there is no such project (idempotent)."""
    monkeypatch.setenv("PROJECTS_WORKSPACE", str(tmp_path))

    session = _session_with_get(None)
    app_no_lifespan.dependency_overrides[get_session] = lambda: session
    try:
        client = TestClient(app_no_lifespan)
        response = client.delete("/v1/projects/123")
        assert response.status_code == 204
    finally:
        app_no_lifespan.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# GET /v1/projects/{id}/findings
# ---------------------------------------------------------------------------
def test_list_findings_returns_404_when_no_project(app_no_lifespan) -> None:
    session = _session_with_get(None)
    app_no_lifespan.dependency_overrides[get_session] = lambda: session
    try:
        client = TestClient(app_no_lifespan)
        response = client.get("/v1/projects/999/findings")
        assert response.status_code == 404
    finally:
        app_no_lifespan.dependency_overrides.clear()


def test_list_findings_returns_items_with_join_data(app_no_lifespan) -> None:
    proj = _make_project(project_id=1)
    finding = SimpleNamespace(
        id=10,
        project_id=1,
        vuln_id="CVE-2026-9001",
        dependency_id=5,
        status="open",
        detected_at=datetime(2026, 5, 26, tzinfo=UTC),
        resolved_at=None,
    )
    # Each row is a tuple (finding, vuln_summary, vuln_severity, package, version).
    row = (finding, "Vuln summary", "HIGH", "lodash", "4.17.0")

    session = _session_with_get(proj)
    count_result = MagicMock()
    count_result.scalar_one = MagicMock(return_value=1)
    list_result = MagicMock()
    list_result.all = MagicMock(return_value=[row])

    session.execute = AsyncMock(side_effect=[count_result, list_result])

    app_no_lifespan.dependency_overrides[get_session] = lambda: session
    try:
        client = TestClient(app_no_lifespan)
        response = client.get("/v1/projects/1/findings")
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["total"] == 1
        item = body["items"][0]
        assert item["vuln_id"] == "CVE-2026-9001"
        assert item["vuln_summary"] == "Vuln summary"
        assert item["vuln_severity"] == "HIGH"
        assert item["package"] == "lodash"
        assert item["version"] == "4.17.0"
    finally:
        app_no_lifespan.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# POST /v1/projects/{id}/scan
# ---------------------------------------------------------------------------
def test_post_scan_returns_queued(app_no_lifespan) -> None:
    proj = _make_project(project_id=42)
    session = _session_with_get(proj)
    job = MagicMock()
    job.job_id = "scan-job-001"
    pool = MagicMock()
    pool.enqueue_job = AsyncMock(return_value=job)

    app_no_lifespan.dependency_overrides[get_session] = lambda: session
    app_no_lifespan.dependency_overrides[get_arq_pool] = lambda: pool
    try:
        client = TestClient(app_no_lifespan)
        response = client.post("/v1/projects/42/scan")
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["project_id"] == 42
        assert body["status"] == "queued"
        assert body["job_id"] == "scan-job-001"
        pool.enqueue_job.assert_awaited_once_with("scan_project", 42)
    finally:
        app_no_lifespan.dependency_overrides.clear()


def test_post_scan_returns_404_when_no_project(app_no_lifespan) -> None:
    session = _session_with_get(None)
    pool = MagicMock()
    pool.enqueue_job = AsyncMock()
    app_no_lifespan.dependency_overrides[get_session] = lambda: session
    app_no_lifespan.dependency_overrides[get_arq_pool] = lambda: pool
    try:
        client = TestClient(app_no_lifespan)
        response = client.post("/v1/projects/999/scan")
        assert response.status_code == 404
        pool.enqueue_job.assert_not_awaited()
    finally:
        app_no_lifespan.dependency_overrides.clear()


def test_post_scan_returns_503_when_no_pool(app_no_lifespan) -> None:
    proj = _make_project(project_id=1)
    session = _session_with_get(proj)
    app_no_lifespan.dependency_overrides[get_session] = lambda: session
    app_no_lifespan.dependency_overrides[get_arq_pool] = lambda: None
    try:
        client = TestClient(app_no_lifespan)
        response = client.post("/v1/projects/1/scan")
        assert response.status_code == 503
    finally:
        app_no_lifespan.dependency_overrides.clear()
