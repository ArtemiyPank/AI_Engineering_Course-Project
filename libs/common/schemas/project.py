"""Pydantic API response schemas for projects and exposure findings.

Used by api_gateway endpoints (see ``services/api_gateway/app/routers/projects.py``):

* :class:`ProjectCreate` — POST /v1/projects body.
* :class:`ProjectRead`, :class:`ProjectListResponse` — list and details.
* :class:`ProjectDependencyRead` — dependency card.
* :class:`ExposureFindingRead`, :class:`FindingsListResponse` — findings list
  with join data of the vulnerability and the package.
* :class:`ScanTriggerResponse` — response of ``POST /v1/projects/{id}/scan``.
"""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


class ProjectCreate(BaseModel):
    """Request body for ``POST /v1/projects``."""

    name: str
    source_type: Literal["local", "git"]
    location: str


class ProjectRead(BaseModel):
    """Project card.

    ``dependency_count`` and ``finding_count`` are computed via JOIN at read
    time. ``scan_status`` is a hint for the UI:

    * ``not_scanned``     — ``last_scanned_at`` is null;
    * ``no_manifests``    — scan ran but Trivy didn't recognize any lockfiles
      (likely because the project has only manifests like ``package.json``
      / ``.csproj`` without resolved lockfiles);
    * ``clean``           — packages found but no vulnerabilities;
    * ``vulnerable``      — packages found and at least one finding.
    """

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    source_type: str
    location: str
    workspace_path: str | None = None
    created_at: datetime
    last_scanned_at: datetime | None = None
    dependency_count: int = 0
    finding_count: int = 0
    scan_status: Literal["not_scanned", "no_manifests", "clean", "vulnerable"] = (
        "not_scanned"
    )


class ProjectListResponse(BaseModel):
    """Response of ``GET /v1/projects`` with pagination."""

    items: list[ProjectRead]
    total: int


class ProjectDependencyRead(BaseModel):
    """Project dependency card."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    ecosystem: str
    package: str
    version: str
    manifest_path: str | None = None


class ExposureFindingRead(BaseModel):
    """Exposure-finding card (enriched with join data)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    vuln_id: str
    dependency_id: int | None
    status: str
    detected_at: datetime
    resolved_at: datetime | None = None
    # join data (enrichment from vulnerabilities + project_dependencies).
    vuln_summary: str | None = None
    vuln_severity: str | None = None
    package: str | None = None
    version: str | None = None


class FindingsListResponse(BaseModel):
    """Response of ``GET /v1/projects/{id}/findings`` with pagination."""

    items: list[ExposureFindingRead]
    total: int


class ScanTriggerResponse(BaseModel):
    """Response of ``POST /v1/projects/{id}/scan``."""

    project_id: int
    job_id: str | None
    status: Literal["queued", "started"]


__all__ = [
    "ExposureFindingRead",
    "FindingsListResponse",
    "ProjectCreate",
    "ProjectDependencyRead",
    "ProjectListResponse",
    "ProjectRead",
    "ScanTriggerResponse",
]
