"""enrichment tables: cvss_scores + kev_flags

Revision ID: 0002_enrichment_tables
Revises: 0001_initial
Create Date: 2026-05-26

"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0002_enrichment_tables"
down_revision: str | Sequence[str] | None = "0001_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ── cvss_scores ────────────────────────────────────────────────────
    op.create_table(
        "cvss_scores",
        sa.Column("vuln_id", sa.String(length=64), nullable=False),
        sa.Column("version", sa.String(length=8), nullable=False),
        sa.Column("vector", sa.String(length=255), nullable=False),
        sa.Column("base_score", sa.Float(), nullable=False),
        sa.Column("base_severity", sa.String(length=16), nullable=True),
        sa.Column("exploitability_score", sa.Float(), nullable=True),
        sa.Column("impact_score", sa.Float(), nullable=True),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["vuln_id"],
            ["vulnerabilities.id"],
            name=op.f("fk_cvss_scores_vuln_id_vulnerabilities"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("vuln_id", "version", name=op.f("pk_cvss_scores")),
    )
    op.create_index(
        op.f("ix_cvss_scores_base_score"),
        "cvss_scores",
        ["base_score"],
        unique=False,
    )

    # ── kev_flags ──────────────────────────────────────────────────────
    op.create_table(
        "kev_flags",
        sa.Column("vuln_id", sa.String(length=64), nullable=False),
        sa.Column("date_added", sa.Date(), nullable=False),
        sa.Column("due_date", sa.Date(), nullable=True),
        sa.Column("vendor_project", sa.String(length=128), nullable=True),
        sa.Column("product", sa.String(length=128), nullable=True),
        sa.Column("vulnerability_name", sa.String(length=255), nullable=True),
        sa.Column(
            "ransomware_use",
            sa.Boolean(),
            nullable=False,
            server_default="false",
        ),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["vuln_id"],
            ["vulnerabilities.id"],
            name=op.f("fk_kev_flags_vuln_id_vulnerabilities"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("vuln_id", name=op.f("pk_kev_flags")),
    )


def downgrade() -> None:
    op.drop_table("kev_flags")
    op.drop_index(
        op.f("ix_cvss_scores_base_score"),
        table_name="cvss_scores",
    )
    op.drop_table("cvss_scores")
