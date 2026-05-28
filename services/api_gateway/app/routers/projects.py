"""HTTP endpoints for project CRUD and viewing exposure findings.

* ``POST   /v1/projects``                — register a project (409 on a duplicate name).
* ``GET    /v1/projects``                — paginated list.
* ``GET    /v1/projects/{id}``           — project details (404 if missing).
* ``DELETE /v1/projects/{id}``           — delete the project + workspace dir (204).
* ``GET    /v1/projects/{id}/findings``  — list of findings with join data.
* ``POST   /v1/projects/{id}/scan``      — enqueue scan_project in arq (503 without a pool).

Cloning / removing the workspace are synchronous operations inside the
handler (rather than a separate arq job): this simplifies error handling
(for example, an invalid git URL -> 422 ProjectCloneError) and does not
require waiting for the worker to get validation feedback. Heavy work
(Trivy) goes into arq.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from libs.common.db.models import (
    ExposureFinding,
    Project,
    ProjectDependency,
    Vulnerability,
)
from libs.common.db.session import get_session
from libs.common.exposure.projects import (
    ProjectAlreadyExistsError,
    ProjectRegistration,
    delete_project,
    register_project,
)
from libs.common.schemas.project import (
    ExposureFindingRead,
    FindingsListResponse,
    ProjectCreate,
    ProjectListResponse,
    ProjectRead,
    ScanTriggerResponse,
)
from services.api_gateway.app.routers.sync import get_arq_pool

router = APIRouter(prefix="/v1/projects", tags=["projects"])


def _workspace_root() -> Path:
    """Workspace root for projects (env ``PROJECTS_WORKSPACE``)."""
    return Path(os.getenv("PROJECTS_WORKSPACE", "/workspace"))


async def _project_to_read(session: AsyncSession, project: Project) -> ProjectRead:
    """Build a :class:`ProjectRead` from a Project row + JOIN counts.

    Adds ``dependency_count`` / ``finding_count`` / ``scan_status`` so the
    UI can immediately tell whether a scan found anything useful (a project
    without lockfiles gets ``scan_status='no_manifests'``).
    """
    dep_count = (
        await session.execute(
            select(func.count()).select_from(ProjectDependency).where(
                ProjectDependency.project_id == project.id
            )
        )
    ).scalar_one()
    finding_count = (
        await session.execute(
            select(func.count()).select_from(ExposureFinding).where(
                ExposureFinding.project_id == project.id
            )
        )
    ).scalar_one()

    if project.last_scanned_at is None:
        scan_status = "not_scanned"
    elif dep_count == 0:
        scan_status = "no_manifests"
    elif finding_count == 0:
        scan_status = "clean"
    else:
        scan_status = "vulnerable"

    return ProjectRead(
        id=project.id,
        name=project.name,
        source_type=project.source_type,
        location=project.location,
        workspace_path=project.workspace_path,
        created_at=project.created_at,
        last_scanned_at=project.last_scanned_at,
        dependency_count=dep_count,
        finding_count=finding_count,
        scan_status=scan_status,
    )


# ---------------------------------------------------------------------------
# CRUD.
# ---------------------------------------------------------------------------
@router.post(
    "",
    response_model=ProjectRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_project(
    payload: ProjectCreate,
    session: AsyncSession = Depends(get_session),
) -> ProjectRead:
    """Register a project. 409 if the name is already taken."""
    registration = ProjectRegistration(
        name=payload.name,
        source_type=payload.source_type,
        location=payload.location,
    )
    try:
        project = await register_project(session, registration, _workspace_root())
    except ProjectAlreadyExistsError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    return await _project_to_read(session, project)


@router.get("", response_model=ProjectListResponse)
async def list_projects(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    session: AsyncSession = Depends(get_session),
) -> ProjectListResponse:
    """Paginated list of registered projects."""
    total = (
        await session.execute(select(func.count()).select_from(Project))
    ).scalar_one()
    rows = (
        await session.execute(
            select(Project)
            .order_by(Project.created_at.desc(), Project.id.desc())
            .limit(limit)
            .offset(offset)
        )
    ).scalars().all()
    items = [await _project_to_read(session, p) for p in rows]
    return ProjectListResponse(items=items, total=total)


@router.get("/{project_id}", response_model=ProjectRead)
async def get_project(
    project_id: int,
    session: AsyncSession = Depends(get_session),
) -> ProjectRead:
    """Project details. 404 if missing."""
    project = await session.get(Project, project_id)
    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"project {project_id} not found",
        )
    return await _project_to_read(session, project)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project_endpoint(
    project_id: int,
    session: AsyncSession = Depends(get_session),
) -> None:
    """Delete a project + its workspace directory. 204 even if already deleted."""
    await delete_project(session, project_id, _workspace_root())


# ---------------------------------------------------------------------------
# Findings.
# ---------------------------------------------------------------------------
@router.get(
    "/{project_id}/findings",
    response_model=FindingsListResponse,
)
async def list_findings(
    project_id: int,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    session: AsyncSession = Depends(get_session),
) -> FindingsListResponse:
    """List of a project's findings with enrichment (summary/severity/package/version).

    404 if the project does not exist (so the client can distinguish "no
    findings" from "this project does not exist at all").
    """
    project = await session.get(Project, project_id)
    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"project {project_id} not found",
        )

    base = (
        select(
            ExposureFinding,
            Vulnerability.summary.label("vuln_summary"),
            Vulnerability.severity_raw.label("vuln_severity"),
            ProjectDependency.package.label("package"),
            ProjectDependency.version.label("version"),
        )
        .select_from(ExposureFinding)
        .outerjoin(Vulnerability, Vulnerability.id == ExposureFinding.vuln_id)
        .outerjoin(
            ProjectDependency,
            ProjectDependency.id == ExposureFinding.dependency_id,
        )
        .where(ExposureFinding.project_id == project_id)
        .order_by(ExposureFinding.detected_at.desc(), ExposureFinding.id.desc())
    )
    count_stmt = (
        select(func.count())
        .select_from(ExposureFinding)
        .where(ExposureFinding.project_id == project_id)
    )

    total = (await session.execute(count_stmt)).scalar_one()
    rows = (await session.execute(base.limit(limit).offset(offset))).all()

    items: list[ExposureFindingRead] = []
    for row in rows:
        finding = row[0]
        items.append(
            ExposureFindingRead(
                id=finding.id,
                project_id=finding.project_id,
                vuln_id=finding.vuln_id,
                dependency_id=finding.dependency_id,
                status=finding.status,
                detected_at=finding.detected_at,
                resolved_at=finding.resolved_at,
                vuln_summary=row[1],
                vuln_severity=row[2],
                package=row[3],
                version=row[4],
            )
        )
    return FindingsListResponse(items=items, total=total)


# ---------------------------------------------------------------------------
# Scan trigger.
# ---------------------------------------------------------------------------
@router.post(
    "/{project_id}/scan",
    response_model=ScanTriggerResponse,
)
async def trigger_scan(
    project_id: int,
    session: AsyncSession = Depends(get_session),
    arq_pool: Any | None = Depends(get_arq_pool),
) -> ScanTriggerResponse:
    """Enqueue the ``scan_project`` job in arq. 404 if the project is missing, 503 without a pool."""
    project = await session.get(Project, project_id)
    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"project {project_id} not found",
        )

    if arq_pool is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="arq pool is not available (Redis unreachable?)",
        )

    job = await arq_pool.enqueue_job("scan_project", project_id)
    job_id = getattr(job, "job_id", None) if job is not None else None

    return ScanTriggerResponse(
        project_id=project_id,
        job_id=job_id,
        status="queued",
    )
