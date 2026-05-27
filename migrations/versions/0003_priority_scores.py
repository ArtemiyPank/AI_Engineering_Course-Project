"""priority_scores: persisted priority computations (rule + ai)

Revision ID: 0003_priority_scores
Revises: 0002_enrichment_tables
Create Date: 2026-05-26

"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0003_priority_scores"
down_revision: str | Sequence[str] | None = "0002_enrichment_tables"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "priority_scores",
        sa.Column("vuln_id", sa.String(length=64), nullable=False),
        sa.Column("computed_by", sa.String(length=16), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column(
            "factors",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="{}",
        ),
        sa.Column("reasoning", sa.Text(), nullable=True),
        sa.Column(
            "computed_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["vuln_id"],
            ["vulnerabilities.id"],
            name=op.f("fk_priority_scores_vuln_id_vulnerabilities"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "vuln_id", "computed_by", name=op.f("pk_priority_scores")
        ),
    )
    op.create_index(
        op.f("ix_priority_scores_score"),
        "priority_scores",
        ["score"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        op.f("ix_priority_scores_score"),
        table_name="priority_scores",
    )
    op.drop_table("priority_scores")
