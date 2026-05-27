"""Unit tests for the ``POST /v1/enrich/{vuln_id}`` endpoint without real Redis/arq.

The pattern mirrors :mod:`tests.unit.test_sync_endpoint`: we replace
``get_arq_pool`` via ``app.dependency_overrides``.
"""
from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from services.api_gateway.app.main import make_app
from services.api_gateway.app.routers.sync import get_arq_pool


@pytest.fixture()
def app_no_lifespan():
    app = make_app()
    app.router.lifespan_context = None
    return app


def test_post_enrich_returns_queued_when_pool_available(app_no_lifespan) -> None:
    mock_job = MagicMock()
    mock_job.job_id = "enrich-job-001"

    mock_pool = MagicMock()
    mock_pool.enqueue_job = AsyncMock(return_value=mock_job)

    app_no_lifespan.dependency_overrides[get_arq_pool] = lambda: mock_pool
    try:
        client = TestClient(app_no_lifespan)
        response = client.post("/v1/enrich/CVE-2021-44228")

        assert response.status_code == 200
        payload = response.json()
        assert payload["status"] == "queued"
        assert payload["vuln_id"] == "CVE-2021-44228"
        assert payload["job_id"] == "enrich-job-001"

        mock_pool.enqueue_job.assert_awaited_once_with(
            "enrich_vuln", "CVE-2021-44228"
        )
    finally:
        app_no_lifespan.dependency_overrides.clear()


def test_post_enrich_returns_503_when_pool_unavailable(app_no_lifespan) -> None:
    app_no_lifespan.dependency_overrides[get_arq_pool] = lambda: None
    try:
        client = TestClient(app_no_lifespan)
        response = client.post("/v1/enrich/CVE-2021-44228")

        assert response.status_code == 503
        assert "arq pool" in response.json()["detail"].lower()
    finally:
        app_no_lifespan.dependency_overrides.clear()


def test_post_enrich_returns_queued_even_when_pool_returns_no_job(
    app_no_lifespan,
) -> None:
    """If enqueue_job returned None (duplicate job_id?) — the endpoint is still queued."""
    mock_pool = MagicMock()
    mock_pool.enqueue_job = AsyncMock(return_value=None)

    app_no_lifespan.dependency_overrides[get_arq_pool] = lambda: mock_pool
    try:
        client = TestClient(app_no_lifespan)
        response = client.post("/v1/enrich/GHSA-jfh8-c2jp-5v3q")

        assert response.status_code == 200
        payload = response.json()
        assert payload["status"] == "queued"
        assert payload["vuln_id"] == "GHSA-jfh8-c2jp-5v3q"
        assert payload["job_id"] is None
    finally:
        app_no_lifespan.dependency_overrides.clear()
