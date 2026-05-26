"""Tests for the shared FastAPI app-factory from libs.common.app_factory."""
from __future__ import annotations

import uuid

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from libs.common.app_factory import create_app


@pytest.fixture()
def app() -> FastAPI:
    return create_app("test_service")


@pytest.fixture()
def client(app: FastAPI) -> TestClient:
    return TestClient(app)


def test_create_app_returns_fastapi_with_title(app: FastAPI) -> None:
    """create_app returns a FastAPI instance with the correct title."""
    assert isinstance(app, FastAPI)
    assert app.title == "test_service"
    assert app.version == "0.1.0"


def test_create_app_custom_version() -> None:
    app = create_app("test_service", version="1.2.3")
    assert app.version == "1.2.3"


def test_healthz_returns_ok(client: TestClient) -> None:
    """GET /healthz returns 200 with the correct JSON."""
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "test_service",
        "version": "0.1.0",
    }


def test_readyz_returns_ready(client: TestClient) -> None:
    """GET /readyz returns 200 with the correct JSON."""
    response = client.get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "service": "test_service"}


def test_request_id_header_preserved(client: TestClient) -> None:
    """A request with an X-Request-ID header — the response contains the same header."""
    response = client.get("/healthz", headers={"X-Request-ID": "abc-123"})
    assert response.status_code == 200
    assert response.headers.get("X-Request-ID") == "abc-123"


def test_request_id_generated_when_missing(client: TestClient) -> None:
    """Without X-Request-ID the middleware must generate a valid UUID4."""
    response = client.get("/healthz")
    assert response.status_code == 200
    request_id = response.headers.get("X-Request-ID")
    assert request_id is not None
    # Must be a valid UUID4
    parsed = uuid.UUID(request_id)
    assert parsed.version == 4


def test_openapi_available(client: TestClient) -> None:
    """The OpenAPI schema is reachable."""
    response = client.get("/openapi.json")
    assert response.status_code == 200
    data = response.json()
    assert data["info"]["title"] == "test_service"
