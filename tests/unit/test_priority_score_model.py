"""Unit tests for the PriorityScore model (Phase 3).

We verify SQLAlchemy metadata without a live DB: table name, columns,
composite PK, FK with CASCADE, index on score, server_default on factors
and the relationship on Vulnerability.
"""
from __future__ import annotations


# ---------------------------------------------------------------------------
# 1. Import without errors.
# ---------------------------------------------------------------------------
def test_priority_score_import() -> None:
    """PriorityScore imports from libs.common.db.models."""
    from libs.common.db.models import PriorityScore

    assert PriorityScore is not None


# ---------------------------------------------------------------------------
# 2. Base.metadata.tables contains "priority_scores".
# ---------------------------------------------------------------------------
def test_metadata_contains_priority_scores_table() -> None:
    from libs.common.db.models import Base

    assert "priority_scores" in Base.metadata.tables


# ---------------------------------------------------------------------------
# 3. Table name.
# ---------------------------------------------------------------------------
def test_priority_score_tablename() -> None:
    from libs.common.db.models import PriorityScore

    assert PriorityScore.__tablename__ == "priority_scores"


# ---------------------------------------------------------------------------
# 4. Composite PK (vuln_id, computed_by).
# ---------------------------------------------------------------------------
def test_priority_score_composite_primary_key() -> None:
    from libs.common.db.models import PriorityScore

    pk_cols = {c.name for c in PriorityScore.__table__.primary_key.columns}
    assert pk_cols == {"vuln_id", "computed_by"}


def test_priority_score_columns_present() -> None:
    from libs.common.db.models import PriorityScore

    cols = set(PriorityScore.__table__.columns.keys())
    expected_cols = {
        "vuln_id",
        "computed_by",
        "score",
        "factors",
        "reasoning",
        "computed_at",
    }
    assert expected_cols.issubset(cols), f"missing: {expected_cols - cols}"


def test_priority_score_required_columns_not_nullable() -> None:
    from libs.common.db.models import PriorityScore

    cols = PriorityScore.__table__.columns
    assert cols["vuln_id"].nullable is False
    assert cols["computed_by"].nullable is False
    assert cols["score"].nullable is False
    assert cols["factors"].nullable is False


def test_priority_score_reasoning_nullable() -> None:
    from libs.common.db.models import PriorityScore

    assert PriorityScore.__table__.columns["reasoning"].nullable is True


# ---------------------------------------------------------------------------
# 5. FK to vulnerabilities with CASCADE.
# ---------------------------------------------------------------------------
def test_priority_score_has_fk_to_vulnerability_with_cascade() -> None:
    from libs.common.db.models import PriorityScore

    fks = list(PriorityScore.__table__.columns["vuln_id"].foreign_keys)
    assert len(fks) == 1
    fk = fks[0]
    assert fk.column.table.name == "vulnerabilities"
    assert fk.column.name == "id"
    assert fk.ondelete == "CASCADE"


# ---------------------------------------------------------------------------
# 6. score — an indexed column (sort/filter by score).
# ---------------------------------------------------------------------------
def test_priority_score_score_is_indexed() -> None:
    from libs.common.db.models import PriorityScore

    score_col = PriorityScore.__table__.columns["score"]
    assert score_col.index is True, "score must have index=True"


# ---------------------------------------------------------------------------
# 7. factors — server_default = "{}".
# ---------------------------------------------------------------------------
def test_priority_score_factors_has_server_default() -> None:
    from libs.common.db.models import PriorityScore

    col = PriorityScore.__table__.columns["factors"]
    assert col.server_default is not None
    rendered = str(col.server_default.arg) if hasattr(col.server_default, "arg") else ""
    assert "{}" in rendered


# ---------------------------------------------------------------------------
# 8. Vulnerability has the priority_scores relationship: list, cascade delete-orphan.
# ---------------------------------------------------------------------------
def test_vulnerability_has_priority_scores_relationship() -> None:
    from sqlalchemy import inspect

    from libs.common.db.models import Vulnerability

    mapper = inspect(Vulnerability)
    rel_names = {rel.key for rel in mapper.relationships}
    assert "priority_scores" in rel_names


def test_vulnerability_priority_scores_is_list_cascade_delete_orphan() -> None:
    from sqlalchemy import inspect

    from libs.common.db.models import Vulnerability

    mapper = inspect(Vulnerability)
    rels = {rel.key: rel for rel in mapper.relationships}
    rel = rels["priority_scores"]
    assert rel.uselist is True
    cascade = rel.cascade
    assert cascade.delete_orphan
    assert cascade.delete


# ---------------------------------------------------------------------------
# 9. PriorityScore.vulnerability — back-reference.
# ---------------------------------------------------------------------------
def test_priority_score_has_vulnerability_relationship() -> None:
    from sqlalchemy import inspect

    from libs.common.db.models import PriorityScore

    mapper = inspect(PriorityScore)
    rel_names = {rel.key for rel in mapper.relationships}
    assert "vulnerability" in rel_names


# ---------------------------------------------------------------------------
# 10. PriorityScore is exported in __all__.
# ---------------------------------------------------------------------------
def test_priority_score_in_module_all() -> None:
    from libs.common.db import models

    assert "PriorityScore" in models.__all__
