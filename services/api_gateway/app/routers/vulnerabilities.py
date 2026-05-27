"""HTTP endpoints for viewing vulnerabilities.

All requests are read-only; writes to the DB are done by collector / worker.

* ``GET /v1/vulnerabilities`` — list with pagination, search and sorting
  (by ``modified_at`` or by the priority of the selected provider).
* ``GET /v1/vulnerabilities/{vuln_id}`` — details with history_count,
  sources, CVSS scores, KEV flag and stored priority scores.
"""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from libs.common.db.models import (
    CvssScore,
    KevFlag,
    PriorityScore,
    Vulnerability,
    VulnerabilityHistory,
    VulnerabilitySource,
)
from libs.common.db.session import get_session
from libs.common.schemas.vulnerability import (
    CvssScoreRead,
    KevFlagRead,
    PriorityScoreRead,
    VulnerabilityDetail,
    VulnerabilityListItem,
    VulnerabilityListResponse,
)

router = APIRouter(prefix="/v1/vulnerabilities", tags=["vulnerabilities"])


@router.get("", response_model=VulnerabilityListResponse)
async def list_vulnerabilities(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    search: str | None = Query(
        None,
        description="Search by id (prefix/equals) or substring in summary.",
    ),
    order_by: Literal["modified_at", "priority"] = Query(
        "priority",
        description="Sort: 'priority' (DESC, NULLS LAST) or 'modified_at' (DESC).",
    ),
    provider: Literal["rule", "ai"] = Query(
        "rule",
        description="Which priority provider to use for sorting and enriching the list.",
    ),
    session: AsyncSession = Depends(get_session),
) -> VulnerabilityListResponse:
    """Paginated list of vulnerabilities.

    By default sorts by priority (``priority``) DESC, NULLS LAST —
    vulnerabilities without a computed score go to the bottom of the list.
    ``order_by=modified_at`` is kept for legacy clients and debugging.
    """
    # LEFT JOIN with priority_scores: for each vulnerability we pull the score
    # of the selected provider (if any). NULL -> the vulnerability has not been
    # scored yet.
    score_join = (
        select(PriorityScore.score, PriorityScore.factors, PriorityScore.computed_by)
        .where(PriorityScore.vuln_id == Vulnerability.id)
        .where(PriorityScore.computed_by == provider)
        .subquery()
        .lateral("ps")
    )

    # Alternative: outerjoin with an explicit table.
    base = (
        select(
            Vulnerability,
            PriorityScore.score.label("priority_score"),
            PriorityScore.factors.label("priority_factors"),
            PriorityScore.computed_by.label("priority_provider"),
        )
        .select_from(Vulnerability)
        .outerjoin(
            PriorityScore,
            (PriorityScore.vuln_id == Vulnerability.id)
            & (PriorityScore.computed_by == provider),
        )
    )
    count_stmt = select(func.count()).select_from(Vulnerability)

    if search:
        pattern = f"%{search}%"
        clause = or_(
            Vulnerability.id.ilike(pattern),
            Vulnerability.summary.ilike(pattern),
        )
        base = base.where(clause)
        count_stmt = count_stmt.where(clause)

    if order_by == "priority":
        base = base.order_by(
            PriorityScore.score.desc().nullslast(),
            Vulnerability.modified_at.desc(),
        )
    else:
        base = base.order_by(Vulnerability.modified_at.desc())

    total = (await session.execute(count_stmt)).scalar_one()

    rows = (
        await session.execute(base.limit(limit).offset(offset))
    ).all()
    # score_join is computed on its own; we may leave it unused.
    _ = score_join

    items: list[VulnerabilityListItem] = []
    for row in rows:
        vuln = row[0]
        priority_score = row[1]
        priority_factors = row[2]
        priority_provider = row[3]
        items.append(
            VulnerabilityListItem(
                id=vuln.id,
                aliases=list(vuln.aliases or []),
                summary=vuln.summary,
                severity_raw=vuln.severity_raw,
                published_at=vuln.published_at,
                modified_at=vuln.modified_at,
                first_seen_at=vuln.first_seen_at,
                last_seen_at=vuln.last_seen_at,
                priority_score=priority_score,
                priority_provider=priority_provider,
                priority_factors=priority_factors,
            )
        )

    return VulnerabilityListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        order_by=order_by,
        provider=provider,
    )


@router.get("/{vuln_id}", response_model=VulnerabilityDetail)
async def get_vulnerability(
    vuln_id: str,
    session: AsyncSession = Depends(get_session),
) -> VulnerabilityDetail:
    """Return the vulnerability details. 404 if the record is not found."""
    vuln = (
        await session.execute(
            select(Vulnerability).where(Vulnerability.id == vuln_id)
        )
    ).scalar_one_or_none()

    if vuln is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Vulnerability '{vuln_id}' not found",
        )

    history_count = (
        await session.execute(
            select(func.count())
            .select_from(VulnerabilityHistory)
            .where(VulnerabilityHistory.vuln_id == vuln_id)
        )
    ).scalar_one()

    sources = (
        await session.execute(
            select(VulnerabilitySource.source)
            .where(VulnerabilitySource.vuln_id == vuln_id)
            .order_by(VulnerabilitySource.source)
        )
    ).scalars().all()

    cvss_rows = (
        await session.execute(
            select(CvssScore)
            .where(CvssScore.vuln_id == vuln_id)
            .order_by(CvssScore.version)
        )
    ).scalars().all()

    kev_row = (
        await session.execute(
            select(KevFlag).where(KevFlag.vuln_id == vuln_id)
        )
    ).scalar_one_or_none()

    priority_rows = (
        await session.execute(
            select(PriorityScore)
            .where(PriorityScore.vuln_id == vuln_id)
            .order_by(PriorityScore.computed_by)
        )
    ).scalars().all()

    return VulnerabilityDetail(
        id=vuln.id,
        aliases=list(vuln.aliases or []),
        summary=vuln.summary,
        severity_raw=vuln.severity_raw,
        published_at=vuln.published_at,
        modified_at=vuln.modified_at,
        first_seen_at=vuln.first_seen_at,
        last_seen_at=vuln.last_seen_at,
        details=vuln.details,
        raw=vuln.raw,
        history_count=history_count,
        sources=list(sources),
        cvss_scores=[CvssScoreRead.model_validate(c) for c in cvss_rows],
        kev_flag=KevFlagRead.model_validate(kev_row) if kev_row is not None else None,
        priority_scores=[PriorityScoreRead.model_validate(p) for p in priority_rows],
    )
