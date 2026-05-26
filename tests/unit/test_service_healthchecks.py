"""Parametrized smoke test of /healthz for all services."""
from __future__ import annotations

import importlib

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

SERVICES = [
    "api_gateway",
    "collector",
    "enrichment",
    "priority",
    "exposure",
]


@pytest.mark.parametrize("service_name", SERVICES)
def test_service_healthz(service_name: str) -> None:
    """Every service exports app, and /healthz returns 200 with the correct service."""
    module = importlib.import_module(f"services.{service_name}.app.main")
    app = module.app
    assert isinstance(app, FastAPI)

    client = TestClient(app)
    response = client.get("/healthz")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == service_name
