"""SQLAlchemy 2.0 models for the Vulnerability Analyzer core DB.

The declarative style ``Mapped`` / ``mapped_column`` is used.

Schema:

* ``vulnerabilities`` — current state of a vulnerability (the latest OSV payload).
* ``vulnerability_history`` — append-only history of snapshots for auditing.
* ``vulnerability_sources`` — raw payload per source (osv/nvd/ghsa/kev/exploitdb).
* ``cvss_scores`` — typed CVSS scoring (promoted from JSONB by enrichment).
* ``kev_flags`` — flags for presence in CISA KEV (1:1 to a vulnerability).
* ``priority_scores`` — stored computed priority of a vulnerability (rule / ai).
* ``projects`` — projects analyzed by the user (local / git).
* ``project_dependencies`` — detected project dependencies.
* ``exposure_findings`` — intersection of a dependency and a vulnerability (open/fixed/suppressed).
"""
from __future__ import annotations

from datetime import date, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Base declarative class for all platform ORM models."""


class Vulnerability(Base):
    """Current (last-known) state of a vulnerability."""

    __tablename__ = "vulnerabilities"

    # OSV-compatible identifier: "GHSA-xxx" / "CVE-xxx" / "PYSEC-xxx".
    id: Mapped[str] = mapped_column(String(64), primary_key=True)

    # Alternative identifiers — CVE for GHSA and vice versa.
    aliases: Mapped[list[str]] = mapped_column(
        ARRAY(String),
        nullable=False,
        default=list,
        server_default="{}",
    )

    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)

    # CVSS vector as-is (normalization is the enrichment service's job).
    severity_raw: Mapped[str | None] = mapped_column(String(255), nullable=True)

    published_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # modified_at is used for incremental OSV syncs -> the index is required.
    modified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )

    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # If set and in the future — the priority engine temporarily raises priority
    # (e.g. after an exploit appears).
    priority_bump_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Raw OSV payload of the latest fetch.
    raw: Mapped[dict] = mapped_column(JSONB, nullable=False)

    history: Mapped[list[VulnerabilityHistory]] = relationship(
        back_populates="vulnerability",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    sources: Mapped[list[VulnerabilitySource]] = relationship(
        back_populates="vulnerability",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    cvss_scores: Mapped[list[CvssScore]] = relationship(
        back_populates="vulnerability",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    kev_flag: Mapped[KevFlag | None] = relationship(
        back_populates="vulnerability",
        cascade="all, delete-orphan",
        passive_deletes=True,
        uselist=False,
    )
    priority_scores: Mapped[list[PriorityScore]] = relationship(
        back_populates="vulnerability",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    exposure_findings: Mapped[list[ExposureFinding]] = relationship(
        back_populates="vulnerability",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class VulnerabilityHistory(Base):
    """Append-only snapshot of a vulnerability payload (for auditing and diffs)."""

    __tablename__ = "vulnerability_history"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    vuln_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    snapshot: Mapped[dict] = mapped_column(JSONB, nullable=False)
    # sha256 hex of the canonicalized payload — for dedup of identical snapshots.
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="history")


class VulnerabilitySource(Base):
    """Raw payload per source. Composite PK: (vuln_id, source)."""

    __tablename__ = "vulnerability_sources"

    vuln_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
        primary_key=True,
    )
    # "osv" | "nvd" | "ghsa" | "kev" | "exploitdb"
    source: Mapped[str] = mapped_column(String(32), primary_key=True)
    raw: Mapped[dict] = mapped_column(JSONB, nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="sources")


class CvssScore(Base):
    """Typed CVSS scoring, promoted from JSONB by the enrichment service.

    Composite PK: (vuln_id, version) — a single vulnerability may have
    parallel scores in different CVSS versions (for example, 3.1 and 4.0).
    """

    __tablename__ = "cvss_scores"

    vuln_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
        primary_key=True,
    )
    # "2.0" / "3.0" / "3.1" / "4.0"
    version: Mapped[str] = mapped_column(String(8), primary_key=True)
    vector: Mapped[str] = mapped_column(String(255), nullable=False)
    # base_score is often used as a filter/sort key -> index.
    base_score: Mapped[float] = mapped_column(Float, nullable=False, index=True)
    # NONE / LOW / MEDIUM / HIGH / CRITICAL — optional (not all 2.0 entries have it).
    base_severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    exploitability_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    impact_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    # "nvd" | "ghsa" | "osv"
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="cvss_scores")


class KevFlag(Base):
    """Flag for presence in CISA KEV. PK = vuln_id (one flag per vulnerability)."""

    __tablename__ = "kev_flags"

    vuln_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
        primary_key=True,
    )
    date_added: Mapped[date] = mapped_column(Date, nullable=False)
    due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    vendor_project: Mapped[str | None] = mapped_column(String(128), nullable=True)
    product: Mapped[str | None] = mapped_column(String(128), nullable=True)
    vulnerability_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ransomware_use: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false"
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="kev_flag")


class PriorityScore(Base):
    """Stored computed priority of a vulnerability.

    Composite PK: (vuln_id, computed_by) — this allows storing rule-based
    and AI-based scores side by side for the same vulnerability.
    ``project_id`` will be added in Phase 4 as NULLABLE via migration 0004.
    """

    __tablename__ = "priority_scores"

    vuln_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
        primary_key=True,
    )
    # "rule" | "ai"
    computed_by: Mapped[str] = mapped_column(String(16), primary_key=True)
    # 0.00..10.00 — priority; index is needed for sorting/filtering top-N.
    score: Mapped[float] = mapped_column(Float, nullable=False, index=True)
    # Structured factors (cvss, kev, exploit, age, etc.).
    factors: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    # Human-readable explanation (especially useful for the AI provider).
    reasoning: Mapped[str | None] = mapped_column(Text, nullable=True)
    computed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="priority_scores")


class Project(Base):
    """A project under analysis (locally-mounted directory or git repository).

    ``source_type`` distinguishes the import mode:

    * ``"local"`` — the directory is already accessible inside the container (see ``location``);
    * ``"git"``  — ``location`` holds the URL, ``workspace_path`` is filled by
      the exposure service after cloning.
    """

    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    # "local" | "git"
    source_type: Mapped[str] = mapped_column(String(16), nullable=False)
    # for git: url; for local: path inside the container (/workspace/<name>/...).
    location: Mapped[str] = mapped_column(Text, nullable=False)
    # actual path where the project was cloned/mounted (filled by the exposure service).
    workspace_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_scanned_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    dependencies: Mapped[list[ProjectDependency]] = relationship(
        back_populates="project",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    findings: Mapped[list[ExposureFinding]] = relationship(
        back_populates="project",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class ProjectDependency(Base):
    """A detected project dependency (purl-like triple ecosystem/package/version).

    UNIQUE on (project_id, ecosystem, package, version, manifest_path) —
    the same dependency must not be duplicated within a single manifest.
    """

    __tablename__ = "project_dependencies"
    __table_args__ = (
        UniqueConstraint(
            "project_id",
            "ecosystem",
            "package",
            "version",
            "manifest_path",
            name="uq_project_dependency_identity",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("projects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # "PyPI" | "npm" | "Go" | "Maven" | ... (osv-compatible notation)
    ecosystem: Mapped[str] = mapped_column(String(32), nullable=False)
    package: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    # Relative path to the manifest (requirements.txt, package.json, ...).
    manifest_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    project: Mapped[Project] = relationship(back_populates="dependencies")
    findings: Mapped[list[ExposureFinding]] = relationship(back_populates="dependency")


class ExposureFinding(Base):
    """Intersection of a project dependency with a known vulnerability.

    ``dependency_id`` is optional and becomes NULL when the dependency is
    deleted (ON DELETE SET NULL), to preserve the history of the finding.

    UNIQUE on (project_id, vuln_id, dependency_id). NULL values of
    ``dependency_id`` will produce duplicates — this is an acceptable
    trade-off for simplicity (a partial unique index with COALESCE can be
    added later).
    """

    __tablename__ = "exposure_findings"
    __table_args__ = (
        UniqueConstraint(
            "project_id",
            "vuln_id",
            "dependency_id",
            name="uq_exposure_finding_identity",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("projects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    vuln_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    dependency_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey("project_dependencies.id", ondelete="SET NULL"),
        nullable=True,
    )
    # "open" | "fixed" | "suppressed"
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="open"
    )
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    project: Mapped[Project] = relationship(back_populates="findings")
    vulnerability: Mapped[Vulnerability] = relationship(back_populates="exposure_findings")
    dependency: Mapped[ProjectDependency | None] = relationship(back_populates="findings")


__all__ = [
    "Base",
    "CvssScore",
    "ExposureFinding",
    "KevFlag",
    "PriorityScore",
    "Project",
    "ProjectDependency",
    "Vulnerability",
    "VulnerabilityHistory",
    "VulnerabilitySource",
]
