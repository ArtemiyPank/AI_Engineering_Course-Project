"""Global pytest fixtures for the whole project."""
from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every test gets an isolated env free of leftovers from the user's shell."""
    for var in (
        "POSTGRES_USER",
        "POSTGRES_PASSWORD",
        "POSTGRES_DB",
        "POSTGRES_HOST",
        "POSTGRES_PORT",
        "DATABASE_URL",
        "REDIS_URL",
        "NVD_API_KEY",
        "GITHUB_TOKEN",
        "ANTHROPIC_API_KEY",
        "PRIORITY_PROVIDER",
        "LOG_LEVEL",
        "ENVIRONMENT",
    ):
        monkeypatch.delenv(var, raising=False)
    # The minimum required for config import.
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://test:test@localhost:5432/test")
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
