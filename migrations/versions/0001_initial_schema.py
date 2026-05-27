"""initial schema: vulnerabilities + history + sources

Revision ID: 0001_initial
Revises:
Create Date: 2026-05-26

"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0001_initial"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ── vulnerabilities ────────────────────────────────────────────────
    op.create_table(
        "vulnerabilities",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column(
            "aliases",
            postgresql.ARRAY(sa.String()),
            nullable=False,
            server_default="{}",
        ),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("details", sa.Text(), nullable=True),
        sa.Column("severity_raw", sa.String(length=255), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("modified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "first_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("priority_bump_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("raw", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vulnerabilities")),
    )
    op.create_index(
        op.f("ix_vulnerabilities_modified_at"),
        "vulnerabilities",
        ["modified_at"],
        unique=False,
    )

    # ── vulnerability_history ──────────────────────────────────────────
    op.create_table(
        "vulnerability_history",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("vuln_id", sa.String(length=64), nullable=False),
        sa.Column("snapshot", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "observed_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["vuln_id"],
            ["vulnerabilities.id"],
            name=op.f("fk_vulnerability_history_vuln_id_vulnerabilities"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vulnerability_history")),
    )
    op.create_index(
        op.f("ix_vulnerability_history_vuln_id"),
        "vulnerability_history",
        ["vuln_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_vulnerability_history_content_hash"),
        "vulnerability_history",
        ["content_hash"],
        unique=False,
    )

    # ── vulnerability_sources ──────────────────────────────────────────
    op.create_table(
        "vulnerability_sources",
        sa.Column("vuln_id", sa.String(length=64), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("raw", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["vuln_id"],
            ["vulnerabilities.id"],
            name=op.f("fk_vulnerability_sources_vuln_id_vulnerabilities"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "vuln_id", "source", name=op.f("pk_vulnerability_sources")
        ),
    )


def downgrade() -> None:
    op.drop_table("vulnerability_sources")
    op.drop_index(
        op.f("ix_vulnerability_history_content_hash"),
        table_name="vulnerability_history",
    )
    op.drop_index(
        op.f("ix_vulnerability_history_vuln_id"),
        table_name="vulnerability_history",
    )
    op.drop_table("vulnerability_history")
    op.drop_index(
        op.f("ix_vulnerabilities_modified_at"),
        table_name="vulnerabilities",
    )
    op.drop_table("vulnerabilities")
