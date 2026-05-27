"""Tests for arq worker settings.

Phase 0: verify that WorkerSettings imports and has the expected structure.
In Phase 1+ tests for the pull_osv cron + specific jobs will be added.
"""
from __future__ import annotations

import pytest


def test_worker_settings_importable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://t:t@localhost/t")
    from libs.common.config import get_settings

    get_settings.cache_clear()

    from services.worker.main import WorkerSettings

    assert hasattr(WorkerSettings, "functions")
    assert hasattr(WorkerSettings, "cron_jobs")
    assert hasattr(WorkerSettings, "redis_settings")
    assert hasattr(WorkerSettings, "on_startup")
    assert hasattr(WorkerSettings, "on_shutdown")


def test_noop_task_returns_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sanity check: the stub task returns ok."""
    import asyncio

    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://t:t@localhost/t")

    from libs.common.config import get_settings

    get_settings.cache_clear()

    from services.worker.main import noop

    result = asyncio.run(noop({}))
    assert result == "ok"
