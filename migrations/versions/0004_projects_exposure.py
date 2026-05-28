"""projects + project_dependencies + exposure_findings (Phase 4)

Revision ID: 0004_projects_exposure
Revises: 0003_priority_scores
Create Date: 2026-05-26

"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0004_projects_exposure"
down_revision: str | Sequence[str] | None = "0003_priority_scores"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ── projects ──────────────────────────────────────────────────────
    op.create_table(
        "projects",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("source_type", sa.String(length=16), nullable=False),
        sa.Column("location", sa.Text(), nullable=False),
        sa.Column("workspace_path", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("last_scanned_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_projects")),
        sa.UniqueConstraint("name", name=op.f("uq_projects_name")),
    )

    # ── project_dependencies ──────────────────────────────────────────
    op.create_table(
        "project_dependencies",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("project_id", sa.BigInteger(), nullable=False),
        sa.Column("ecosystem", sa.String(length=32), nullable=False),
        sa.Column("package", sa.String(length=255), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("manifest_path", sa.Text(), nullable=True),
        sa.Column(
            "detected_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["project_id"],
            ["projects.id"],
            name=op.f("fk_project_dependencies_project_id_projects"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_project_dependencies")),
        sa.UniqueConstraint(
            "project_id",
            "ecosystem",
            "package",
            "version",
            "manifest_path",
            name="uq_project_dependency_identity",
        ),
    )
    op.create_index(
        op.f("ix_project_dependencies_project_id"),
        "project_dependencies",
        ["project_id"],
        unique=False,
    )

    # ── exposure_findings ─────────────────────────────────────────────
    op.create_table(
        "exposure_findings",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("project_id", sa.BigInteger(), nullable=False),
        sa.Column("vuln_id", sa.String(length=64), nullable=False),
        sa.Column("dependency_id", sa.BigInteger(), nullable=True),
        sa.Column(
            "status",
            sa.String(length=16),
            nullable=False,
            server_default="open",
        ),
        sa.Column(
            "detected_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["project_id"],
            ["projects.id"],
            name=op.f("fk_exposure_findings_project_id_projects"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["vuln_id"],
            ["vulnerabilities.id"],
            name=op.f("fk_exposure_findings_vuln_id_vulnerabilities"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["dependency_id"],
            ["project_dependencies.id"],
            name=op.f("fk_exposure_findings_dependency_id_project_dependencies"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_exposure_findings")),
        sa.UniqueConstraint(
            "project_id",
            "vuln_id",
            "dependency_id",
            name="uq_exposure_finding_identity",
        ),
    )
    op.create_index(
        op.f("ix_exposure_findings_project_id"),
        "exposure_findings",
        ["project_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_exposure_findings_vuln_id"),
        "exposure_findings",
        ["vuln_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        op.f("ix_exposure_findings_vuln_id"),
        table_name="exposure_findings",
    )
    op.drop_index(
        op.f("ix_exposure_findings_project_id"),
        table_name="exposure_findings",
    )
    op.drop_table("exposure_findings")
    op.drop_index(
        op.f("ix_project_dependencies_project_id"),
        table_name="project_dependencies",
    )
    op.drop_table("project_dependencies")
    op.drop_table("projects")
