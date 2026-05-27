"""HTTP endpoint for manually triggering a priority-scoring job.

Mirror of :mod:`services.api_gateway.app.routers.enrich`: enqueue the arq
``score_vuln`` job with ``vuln_id`` (+ optional ``provider``) and return a
job id. The scoring itself (build_context + provider.score + upsert) lives
in the worker.

503 is returned if the arq pool is not up (Redis is unavailable). In
tests ``get_arq_pool`` is overridden via ``app.dependency_overrides``.
"""
from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status

from libs.common.schemas.vulnerability import ScoreTriggerResponse
from services.api_gateway.app.routers.sync import get_arq_pool

router = APIRouter(prefix="/v1/score", tags=["score"])


@router.post("/{vuln_id}", response_model=ScoreTriggerResponse)
async def trigger_score(
    vuln_id: str,
    provider: Literal["rule", "ai"] = Query(
        "rule", description="Priority provider name (rule|ai)."
    ),
    arq_pool: Any | None = Depends(get_arq_pool),
) -> ScoreTriggerResponse:
    """Enqueue the ``score_vuln`` job into arq.

    503 if the arq pool is not initialized (no Redis).
    """
    if arq_pool is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="arq pool is not available (Redis unreachable?)",
        )

    job = await arq_pool.enqueue_job("score_vuln", vuln_id, provider)
    job_id = getattr(job, "job_id", None) if job is not None else None

    return ScoreTriggerResponse(
        vuln_id=vuln_id,
        provider=provider,
        job_id=job_id,
        status="queued",
    )
