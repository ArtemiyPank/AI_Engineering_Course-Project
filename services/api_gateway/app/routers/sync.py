"""HTTP endpoints for manually triggering background sync jobs.

For the MVP — OSV only. At the FastAPI level this is just an enqueue into
arq: all the real work (HTTP requests to OSV, dedup, upsert) lives in the
worker.

The arq pool is created once in the application lifespan and stored in
``app.state.arq_pool``. The :func:`get_arq_pool` dependency fetches it
and returns either the real pool or ``None`` — in that case the handler
returns 503.

In tests it is most convenient to override :func:`get_arq_pool` via
``app.dependency_overrides``.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from libs.common.schemas.vulnerability import SyncTriggerResponse

router = APIRouter(prefix="/v1/sync", tags=["sync"])


def get_arq_pool(request: Request) -> Any | None:
    """Dependency: return the arq pool from app.state or ``None`` if not up.

    Under the hood it is ``arq.connections.ArqRedis``. We return ``Any`` so
    we do not pull in the arq import at module level (and to simplify
    mocking in tests).
    """
    return getattr(request.app.state, "arq_pool", None)


@router.post("/osv", response_model=SyncTriggerResponse)
async def trigger_osv_sync(
    ecosystem: str = Query("PyPI", description="OSV ecosystem (PyPI/npm/Go/...)"),
    max_records: int | None = Query(
        None,
        ge=1,
        description="Optional — cap the number of processed records.",
    ),
    arq_pool: Any | None = Depends(get_arq_pool),
) -> SyncTriggerResponse:
    """Enqueue the ``pull_osv`` job into arq.

    503 if the arq pool is not initialized (no Redis).
    """
    if arq_pool is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="arq pool is not available (Redis unreachable?)",
        )

    job = await arq_pool.enqueue_job(
        "pull_osv",
        ecosystem=ecosystem,
        max_records=max_records,
    )

    # arq returns a Job with .job_id; if the specific backend returns None
    # (for example, a duplicate job_id), we return None — the status is
    # still queued.
    job_id = getattr(job, "job_id", None) if job is not None else None

    return SyncTriggerResponse(
        ecosystem=ecosystem,
        job_id=job_id,
        status="queued",
    )
