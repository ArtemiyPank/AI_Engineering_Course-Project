"""Async SQLAlchemy wiring for all platform services.

Contents:

* :func:`get_engine` — singleton ``AsyncEngine``, reads ``Settings.database_url``.
* :func:`get_sessionmaker` — ``async_sessionmaker[AsyncSession]`` with
  ``expire_on_commit=False`` (objects remain usable after commit — important
  for FastAPI endpoints, where the session lives within a single request).
* :func:`get_session` — async generator to be used as a FastAPI dependency.
* :func:`reset_engine_cache` / :func:`dispose_engine` — for tests and graceful
  shutdown.
"""
from __future__ import annotations

from collections.abc import AsyncIterator

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from libs.common.config import get_settings

_engine: AsyncEngine | None = None
_sessionmaker: async_sessionmaker[AsyncSession] | None = None


def get_engine() -> AsyncEngine:
    """Return (and cache) the ``AsyncEngine`` built from DATABASE_URL."""
    global _engine
    if _engine is None:
        settings = get_settings()
        _engine = create_async_engine(
            settings.database_url,
            future=True,
            pool_pre_ping=True,
        )
    return _engine


def get_sessionmaker() -> async_sessionmaker[AsyncSession]:
    """Return (and cache) the ``async_sessionmaker``.

    ``expire_on_commit=False`` — the standard for async ORM in FastAPI: after
    commit attributes are not invalidated, so the handler can return the
    object to the client without an extra query.
    """
    global _sessionmaker
    if _sessionmaker is None:
        _sessionmaker = async_sessionmaker(
            bind=get_engine(),
            expire_on_commit=False,
            class_=AsyncSession,
        )
    return _sessionmaker


async def get_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency: opens a session, guarantees close on exit.

    Usage::

        @app.get("/vulns/{vuln_id}")
        async def get_vuln(
            vuln_id: str,
            session: AsyncSession = Depends(get_session),
        ): ...
    """
    maker = get_sessionmaker()
    async with maker() as session:
        yield session


def reset_engine_cache() -> None:
    """Reset the cached engine/sessionmaker.

    Needed in tests when ``DATABASE_URL`` changes between test cases, or
    for re-initialization after settings changes.
    """
    global _engine, _sessionmaker
    _engine = None
    _sessionmaker = None


async def dispose_engine() -> None:
    """Cleanly close the connection pool (call this in lifespan shutdown)."""
    global _engine, _sessionmaker
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _sessionmaker = None


__all__ = [
    "get_engine",
    "get_sessionmaker",
    "get_session",
    "reset_engine_cache",
    "dispose_engine",
]
