"""Shared FastAPI app-factory for all platform microservices.

Contents:
* `create_app` — FastAPI factory with preconfigured healthcheck endpoints,
  request-id middleware and structlog JSON logging.

The database is intentionally not wired up here: each service decides on its
own whether it needs a DB and brings it up in its own `lifespan`.
"""
from __future__ import annotations

import logging
import sys
import uuid
from collections.abc import Awaitable, Callable

import structlog
from fastapi import APIRouter, FastAPI, Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

REQUEST_ID_HEADER = "X-Request-ID"

_structlog_configured = False


def _configure_structlog() -> None:
    """Configure structlog for JSON logs (idempotent)."""
    global _structlog_configured
    if _structlog_configured:
        return

    # Direct stdlib logging to stdout so that container orchestrators
    # see all logs in a uniform way.
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=logging.INFO,
    )

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.INFO),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )

    _structlog_configured = True


class RequestIDMiddleware(BaseHTTPMiddleware):
    """Propagates X-Request-ID through the entire request.

    If the client sent the header — use it, otherwise generate a UUID4.
    The header is duplicated into the response, which simplifies log correlation.
    """

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        incoming = request.headers.get(REQUEST_ID_HEADER)
        request_id = incoming if incoming else str(uuid.uuid4())

        # Store in state so handlers can read it.
        request.state.request_id = request_id

        # Bind to the structlog context — will end up in every log of the request.
        structlog.contextvars.bind_contextvars(request_id=request_id)
        try:
            response = await call_next(request)
        finally:
            structlog.contextvars.unbind_contextvars("request_id")

        response.headers[REQUEST_ID_HEADER] = request_id
        return response


def _build_health_router(service_name: str, version: str) -> APIRouter:
    router = APIRouter(tags=["health"])

    @router.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "service": service_name, "version": version}

    @router.get("/readyz")
    async def readyz() -> dict[str, str]:
        return {"status": "ready", "service": service_name}

    return router


def create_app(service_name: str, version: str = "0.1.0") -> FastAPI:
    """Create a FastAPI application with the base wiring for a microservice.

    Args:
        service_name: service name — used as title and in healthchecks.
        version: service version (lands in `/healthz` and in OpenAPI).

    Returns:
        A configured FastAPI instance.
    """
    _configure_structlog()

    app = FastAPI(
        title=service_name,
        version=version,
        docs_url="/docs",
        openapi_url="/openapi.json",
    )

    app.add_middleware(RequestIDMiddleware)
    app.include_router(_build_health_router(service_name, version))

    return app
