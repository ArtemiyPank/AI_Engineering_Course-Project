"""FastAPI application entry point for api_gateway.

Wires up:
* common /healthz, /readyz, request-id middleware (via ``create_app``);
* ``/v1/vulnerabilities`` — vulnerability list and detail;
* ``/v1/sync/osv`` — manual sync trigger.

The arq pool is created in the lifespan and stored in ``app.state.arq_pool``;
if Redis is unavailable — the pool stays ``None`` and the sync endpoint
returns 503.
"""
from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI

from libs.common.app_factory import create_app
from services.api_gateway.app.routers import enrich as enrich_router
from services.api_gateway.app.routers import projects as projects_router
from services.api_gateway.app.routers import score as score_router
from services.api_gateway.app.routers import sync as sync_router
from services.api_gateway.app.routers import vulnerabilities as vulnerabilities_router

logger = structlog.get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Bring up the arq pool on start, close it cleanly on shutdown.

    If Redis is unavailable — log a warning and leave ``arq_pool=None``.
    This allows the application to start (and serve /healthz,
    /v1/vulnerabilities) even without Redis, while the sync endpoint
    honestly returns 503.
    """
    pool = None
    try:
        from arq.connections import RedisSettings, create_pool

        from libs.common.config import get_settings

        settings = get_settings()
        pool = await create_pool(RedisSettings.from_dsn(settings.redis_url))
        logger.info("arq_pool.created", redis_url=settings.redis_url)
    except Exception as exc:  # noqa: BLE001 - degraded mode, see docstring
        logger.warning("arq_pool.unavailable", error=str(exc))
        pool = None

    app.state.arq_pool = pool
    try:
        yield
    finally:
        if pool is not None:
            try:
                await pool.close(close_connection_pool=True)
            except Exception as exc:  # noqa: BLE001
                logger.warning("arq_pool.close_failed", error=str(exc))
        app.state.arq_pool = None


def make_app() -> FastAPI:
    """Build a ready FastAPI app for api_gateway."""
    app = create_app("api_gateway")
    # Replace the lifespan after create_app — FastAPI stores the router
    # lifespan on the instance, the override is safe.
    app.router.lifespan_context = lifespan
    app.include_router(vulnerabilities_router.router)
    app.include_router(sync_router.router)
    app.include_router(enrich_router.router)
    app.include_router(score_router.router)
    app.include_router(projects_router.router)
    return app


app = make_app()
