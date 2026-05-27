"""HTTP endpoint for manually triggering an enrichment job.

Similar to ``POST /v1/sync/osv``: enqueue the arq ``enrich_vuln`` job
with ``vuln_id`` and return a job id. The actual work (HTTP requests to
NVD/GHSA/KEV/...) lives in the worker.

503 is returned if the arq pool is not up (Redis is unavailable). In
tests ``get_arq_pool`` is overridden via ``app.dependency_overrides``.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from libs.common.schemas.vulnerability import EnrichTriggerResponse
from services.api_gateway.app.routers.sync import get_arq_pool

router = APIRouter(prefix="/v1/enrich", tags=["enrich"])


@router.post("/{vuln_id}", response_model=EnrichTriggerResponse)
async def trigger_enrich(
    vuln_id: str,
    arq_pool: Any | None = Depends(get_arq_pool),
) -> EnrichTriggerResponse:
    """Enqueue the ``enrich_vuln`` job into arq.

    503 if the arq pool is not initialized (no Redis).
    """
    if arq_pool is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="arq pool is not available (Redis unreachable?)",
        )

    job = await arq_pool.enqueue_job("enrich_vuln", vuln_id)
    job_id = getattr(job, "job_id", None) if job is not None else None

    return EnrichTriggerResponse(
        vuln_id=vuln_id,
        job_id=job_id,
        status="queued",
    )
