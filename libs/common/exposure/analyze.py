"""Exposure analysis (intersection of project dependencies x known vulnerabilities).

The :func:`analyze_project` algorithm:

1. Run ``trivy fs`` on ``project.workspace_path``.
2. For each package — upsert :class:`ProjectDependency`
   (uniq by project_id+ecosystem+package+version+manifest_path).
3. For each trivy vulnerability:
   - if ``VulnerabilityID`` already exists in our DB — reuse it;
   - if not — create a *stub* :class:`Vulnerability` with raw=trivy-payload,
     so that FK ``exposure_findings.vuln_id`` references a valid row.
     Later the enrichment pipeline will fetch the real data from OSV/NVD/GHSA.
4. Upsert :class:`ExposureFinding` (uniq by project_id+vuln_id+dependency_id).
5. Update ``project.last_scanned_at``.

Returns :class:`ExposureStats` with a count of every significant event.

Upsert is done via the PG-specific ``ON CONFLICT DO NOTHING`` —
a repeated analyze is idempotent and does not produce duplicates. In unit
tests with mocked sessions the specific SQL is opaque (we only care that
``session.execute(stmt)`` gets called).
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from libs.common.db.models import (
    ExposureFinding,
    Project,
    ProjectDependency,
    Vulnerability,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from libs.common.schemas.trivy import TrivyReport, TrivyVulnerability
    from libs.common.trivy.runner import TrivyRunner

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class ExposureStats:
    """Statistics of a :func:`analyze_project` run.

    Fields:
        packages_seen: unique dependencies in the trivy report.
        findings_new: new ExposureFinding rows (actually inserted).
        findings_existing: ExposureFinding rows that already existed (on-conflict).
        vulns_referenced: all vulnerabilities in the trivy report.
        vulns_unknown: vulnerabilities for which we had to create a stub
            Vulnerability (they were not in our DB).
    """

    packages_seen: int = 0
    findings_new: int = 0
    findings_existing: int = 0
    vulns_referenced: int = 0
    vulns_unknown: int = 0

    def as_dict(self) -> dict[str, int]:
        """Return the stats as a dict (convenient for the arq job result)."""
        return {
            "packages_seen": self.packages_seen,
            "findings_new": self.findings_new,
            "findings_existing": self.findings_existing,
            "vulns_referenced": self.vulns_referenced,
            "vulns_unknown": self.vulns_unknown,
        }


async def analyze_project(
    session: AsyncSession,
    runner: TrivyRunner,
    project: Project,
) -> ExposureStats:
    """Run Trivy on ``project.workspace_path`` and update the DB.

    Args:
        session: SQLAlchemy async session (one ``commit`` at the end).
        runner: :class:`TrivyRunner` — already configured.
        project: an already-saved :class:`Project` object (with a populated
            ``workspace_path``).

    Returns:
        :class:`ExposureStats` with a breakdown of the run.

    Raises:
        ValueError: if ``project.workspace_path`` is empty/None.
        libs.common.trivy.runner.TrivyError: if Trivy failed.
    """
    if not project.workspace_path:
        raise ValueError(
            f"project {project.id!r} has no workspace_path — register/clone first"
        )

    report = await runner.scan_fs(project.workspace_path)
    stats = ExposureStats()
    now = datetime.now(UTC)

    # 1) Dependencies.
    dep_index = await _upsert_dependencies(session, project.id, report, stats)

    # 2) Vulnerabilities + findings.
    await _upsert_vulnerabilities_and_findings(
        session, project.id, report, dep_index, stats, now
    )

    # 3) Mark that the project was scanned.
    project.last_scanned_at = now
    session.add(project)

    await session.commit()
    return stats


# ---------------------------------------------------------------------------
# Internals.
# ---------------------------------------------------------------------------
async def _upsert_dependencies(
    session: AsyncSession,
    project_id: int,
    report: TrivyReport,
    stats: ExposureStats,
) -> dict[tuple[str, str, str, str | None], int]:
    """Upsert each trivy dependency and return the index (key -> dependency_id).

    The key is ``(ecosystem, package, version, manifest_path)``. The index is
    needed to later bind findings to a specific dependency_id.
    """
    dep_index: dict[tuple[str, str, str, str | None], int] = {}

    for ecosystem, pkg, target in report.iter_dependencies():
        key = (ecosystem, pkg.Name, pkg.Version, target or None)
        if key in dep_index:
            continue  # already seen within this report

        # ON CONFLICT DO NOTHING + select id — two operations, but idempotent
        # and works even when the duplicate already existed before.
        ins = (
            pg_insert(ProjectDependency)
            .values(
                project_id=project_id,
                ecosystem=ecosystem,
                package=pkg.Name,
                version=pkg.Version,
                manifest_path=target or None,
            )
            .on_conflict_do_nothing(
                index_elements=[
                    "project_id",
                    "ecosystem",
                    "package",
                    "version",
                    "manifest_path",
                ],
            )
        )
        await session.execute(ins)

        # Get the id — either the just-inserted or the existing one.
        dep_id_stmt = select(ProjectDependency.id).where(
            ProjectDependency.project_id == project_id,
            ProjectDependency.ecosystem == ecosystem,
            ProjectDependency.package == pkg.Name,
            ProjectDependency.version == pkg.Version,
            ProjectDependency.manifest_path == (target or None),
        )
        dep_id = (await session.execute(dep_id_stmt)).scalar_one_or_none()
        if dep_id is not None:
            dep_index[key] = dep_id
            stats.packages_seen += 1

    return dep_index


async def _upsert_vulnerabilities_and_findings(
    session: AsyncSession,
    project_id: int,
    report: TrivyReport,
    dep_index: dict[tuple[str, str, str, str | None], int],
    stats: ExposureStats,
    now: datetime,
) -> None:
    """For each trivy vulnerability — ensure a Vulnerability row exists
    and upsert :class:`ExposureFinding` (uniq by triple).
    """
    for ecosystem, vuln, target in report.iter_vulnerabilities():
        stats.vulns_referenced += 1
        await _ensure_vulnerability_exists(session, vuln, stats, now)

        dep_key = (ecosystem, vuln.PkgName, vuln.InstalledVersion, target or None)
        dep_id = dep_index.get(dep_key)

        # Use RETURNING id to distinguish a freshly-inserted row from one that
        # already existed: with on_conflict_do_nothing RETURNING is empty.
        ins = (
            pg_insert(ExposureFinding)
            .values(
                project_id=project_id,
                vuln_id=vuln.VulnerabilityID,
                dependency_id=dep_id,
                status="open",
                detected_at=now,
            )
            .on_conflict_do_nothing(
                index_elements=["project_id", "vuln_id", "dependency_id"],
            )
            .returning(ExposureFinding.id)
        )
        result = await session.execute(ins)
        inserted_id = result.scalar_one_or_none()
        if inserted_id is not None:
            stats.findings_new += 1
        else:
            stats.findings_existing += 1


async def _ensure_vulnerability_exists(
    session: AsyncSession,
    vuln: TrivyVulnerability,
    stats: ExposureStats,
    now: datetime,
) -> None:
    """Create a stub :class:`Vulnerability` if it does not yet exist in the DB.

    The stub is needed so that FK ``exposure_findings.vuln_id`` references
    an existing row. Fields are filled "minimally" from the trivy payload;
    the enrichment pipeline will later pull in the full data.

    Uses ``INSERT ... ON CONFLICT DO NOTHING``, so a concurrent enrich that
    has already inserted a real record will not be overwritten.
    """
    stub_payload = {
        "id": vuln.VulnerabilityID,
        "source": "trivy",
        "PkgName": vuln.PkgName,
        "InstalledVersion": vuln.InstalledVersion,
        "FixedVersion": vuln.FixedVersion,
        "Severity": vuln.Severity,
        "Title": vuln.Title,
        "Description": vuln.Description,
        "References": list(vuln.References or []),
        "PrimaryURL": vuln.PrimaryURL,
        "DataSource": vuln.DataSource,
    }

    ins = (
        pg_insert(Vulnerability)
        .values(
            id=vuln.VulnerabilityID,
            aliases=[],
            summary=vuln.Title,
            severity_raw=vuln.Severity,
            modified_at=now,
            raw=stub_payload,
        )
        .on_conflict_do_nothing(index_elements=["id"])
        .returning(Vulnerability.id)
    )
    result = await session.execute(ins)
    inserted_id = result.scalar_one_or_none()
    if inserted_id is not None:
        # Actually created a stub — previously this vulnerability was not in our DB.
        stats.vulns_unknown += 1


__all__ = ["ExposureStats", "analyze_project"]
