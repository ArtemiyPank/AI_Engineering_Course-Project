"""Unit tests for the ``POST /v1/sync/osv`` endpoint without a real Redis.

The arq pool is overridden via ``app.dependency_overrides[get_arq_pool]``:

* success — the mock returns an object with ``.job_id``, response 200 + queued;
* fallback — the override returns ``None``, response 503.
"""
from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from services.api_gateway.app.main import make_app
from services.api_gateway.app.routers.sync import get_arq_pool


@pytest.fixture()
def app_no_lifespan():
    """FastAPI app without lifespan startup (TestClient as a context manager
    runs the lifespan, so we use the app directly via TestClient ASGI calls
    without a with-block)."""
    app = make_app()
    # Clear the lifespan so TestClient does not try to bring up a real arq pool.
    app.router.lifespan_context = None
    return app


def test_post_osv_sync_returns_queued_when_pool_available(app_no_lifespan) -> None:
    """If the arq pool is mocked and accepts enqueue_job → 200 + queued + job_id."""
    mock_job = MagicMock()
    mock_job.job_id = "job-abc-123"

    mock_pool = MagicMock()
    mock_pool.enqueue_job = AsyncMock(return_value=mock_job)

    app_no_lifespan.dependency_overrides[get_arq_pool] = lambda: mock_pool
    try:
        client = TestClient(app_no_lifespan)
        response = client.post("/v1/sync/osv", params={"ecosystem": "PyPI"})

        assert response.status_code == 200
        payload = response.json()
        assert payload == {
            "ecosystem": "PyPI",
            "job_id": "job-abc-123",
            "status": "queued",
        }
        mock_pool.enqueue_job.assert_awaited_once_with(
            "pull_osv", ecosystem="PyPI", max_records=None
        )
    finally:
        app_no_lifespan.dependency_overrides.clear()


def test_post_osv_sync_passes_max_records(app_no_lifespan) -> None:
    """The ``max_records`` query parameter is forwarded into enqueue_job."""
    mock_job = MagicMock()
    mock_job.job_id = "job-xyz"
    mock_pool = MagicMock()
    mock_pool.enqueue_job = AsyncMock(return_value=mock_job)

    app_no_lifespan.dependency_overrides[get_arq_pool] = lambda: mock_pool
    try:
        client = TestClient(app_no_lifespan)
        response = client.post(
            "/v1/sync/osv",
            params={"ecosystem": "npm", "max_records": 25},
        )

        assert response.status_code == 200
        assert response.json()["ecosystem"] == "npm"
        mock_pool.enqueue_job.assert_awaited_once_with(
            "pull_osv", ecosystem="npm", max_records=25
        )
    finally:
        app_no_lifespan.dependency_overrides.clear()


def test_post_osv_sync_returns_503_when_pool_unavailable(app_no_lifespan) -> None:
    """If the arq pool is not available → 503."""
    app_no_lifespan.dependency_overrides[get_arq_pool] = lambda: None
    try:
        client = TestClient(app_no_lifespan)
        response = client.post("/v1/sync/osv", params={"ecosystem": "PyPI"})

        assert response.status_code == 503
        assert "arq pool" in response.json()["detail"].lower()
    finally:
        app_no_lifespan.dependency_overrides.clear()


def test_post_osv_sync_validates_max_records(app_no_lifespan) -> None:
    """``max_records`` must be >= 1; otherwise FastAPI returns 422."""
    mock_pool = MagicMock()
    mock_pool.enqueue_job = AsyncMock()
    app_no_lifespan.dependency_overrides[get_arq_pool] = lambda: mock_pool
    try:
        client = TestClient(app_no_lifespan)
        response = client.post(
            "/v1/sync/osv",
            params={"max_records": 0},
        )
        assert response.status_code == 422
        mock_pool.enqueue_job.assert_not_awaited()
    finally:
        app_no_lifespan.dependency_overrides.clear()
