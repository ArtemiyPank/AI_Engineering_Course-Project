"""Unit tests for the enrichment-phase models: CvssScore and KevFlag.

We verify SQLAlchemy metadata without a live DB: table names, columns,
primary/foreign keys, indexes and relationships.
"""
from __future__ import annotations


# ---------------------------------------------------------------------------
# 1. Import without errors.
# ---------------------------------------------------------------------------
def test_enrichment_models_import() -> None:
    """CvssScore and KevFlag import from libs.common.db.models."""
    from libs.common.db.models import CvssScore, KevFlag

    assert CvssScore is not None
    assert KevFlag is not None


# ---------------------------------------------------------------------------
# 2. Base.metadata now contains 5 tables (3 base + 2 new).
# ---------------------------------------------------------------------------
def test_metadata_contains_enrichment_tables() -> None:
    from libs.common.db.models import Base

    expected = {
        "vulnerabilities",
        "vulnerability_history",
        "vulnerability_sources",
        "cvss_scores",
        "kev_flags",
    }
    assert expected.issubset(set(Base.metadata.tables.keys()))
    # At this phase the enrichment tables are a required subset.
    # The actual table count may grow in later phases (priority, etc.).
    assert len(Base.metadata.tables) >= 5


# ---------------------------------------------------------------------------
# 3. CvssScore — table name and composite PK.
# ---------------------------------------------------------------------------
def test_cvss_score_tablename() -> None:
    from libs.common.db.models import CvssScore

    assert CvssScore.__tablename__ == "cvss_scores"


def test_cvss_score_composite_primary_key() -> None:
    from libs.common.db.models import CvssScore

    pk_cols = {c.name for c in CvssScore.__table__.primary_key.columns}
    assert pk_cols == {"vuln_id", "version"}


def test_cvss_score_columns_present() -> None:
    from libs.common.db.models import CvssScore

    cols = set(CvssScore.__table__.columns.keys())
    expected_cols = {
        "vuln_id",
        "version",
        "vector",
        "base_score",
        "base_severity",
        "exploitability_score",
        "impact_score",
        "source",
        "fetched_at",
    }
    assert expected_cols.issubset(cols), f"missing: {expected_cols - cols}"


def test_cvss_score_required_columns_not_nullable() -> None:
    from libs.common.db.models import CvssScore

    cols = CvssScore.__table__.columns
    assert cols["vector"].nullable is False
    assert cols["base_score"].nullable is False
    assert cols["source"].nullable is False


def test_cvss_score_optional_columns_nullable() -> None:
    from libs.common.db.models import CvssScore

    cols = CvssScore.__table__.columns
    assert cols["base_severity"].nullable is True
    assert cols["exploitability_score"].nullable is True
    assert cols["impact_score"].nullable is True


# ---------------------------------------------------------------------------
# 4. CvssScore.base_score — an indexed column (filter by score).
# ---------------------------------------------------------------------------
def test_cvss_score_base_score_is_indexed() -> None:
    from libs.common.db.models import CvssScore

    base_score_col = CvssScore.__table__.columns["base_score"]
    assert base_score_col.index is True, "base_score must have index=True"


# ---------------------------------------------------------------------------
# 5. KevFlag — table name and PK = vuln_id.
# ---------------------------------------------------------------------------
def test_kev_flag_tablename() -> None:
    from libs.common.db.models import KevFlag

    assert KevFlag.__tablename__ == "kev_flags"


def test_kev_flag_primary_key_is_vuln_id() -> None:
    from libs.common.db.models import KevFlag

    pk_cols = [c.name for c in KevFlag.__table__.primary_key.columns]
    assert pk_cols == ["vuln_id"]


def test_kev_flag_columns_present() -> None:
    from libs.common.db.models import KevFlag

    cols = set(KevFlag.__table__.columns.keys())
    expected_cols = {
        "vuln_id",
        "date_added",
        "due_date",
        "vendor_project",
        "product",
        "vulnerability_name",
        "ransomware_use",
        "notes",
        "fetched_at",
    }
    assert expected_cols.issubset(cols), f"missing: {expected_cols - cols}"


# ---------------------------------------------------------------------------
# 6. KevFlag.ransomware_use — default = False.
# ---------------------------------------------------------------------------
def test_kev_flag_ransomware_use_default_false() -> None:
    from libs.common.db.models import KevFlag

    col = KevFlag.__table__.columns["ransomware_use"]
    assert col.nullable is False
    # server_default must be set to "false"
    assert col.server_default is not None
    # server_default text (taking into account a possible text() wrapper).
    rendered = str(col.server_default.arg) if hasattr(col.server_default, "arg") else ""
    assert "false" in rendered.lower()


def test_kev_flag_date_added_not_nullable() -> None:
    from libs.common.db.models import KevFlag

    assert KevFlag.__table__.columns["date_added"].nullable is False


# ---------------------------------------------------------------------------
# 7. FK with CASCADE on vulnerabilities for both tables.
# ---------------------------------------------------------------------------
def test_cvss_score_has_fk_to_vulnerability_with_cascade() -> None:
    from libs.common.db.models import CvssScore

    fks = list(CvssScore.__table__.columns["vuln_id"].foreign_keys)
    assert len(fks) == 1
    fk = fks[0]
    assert fk.column.table.name == "vulnerabilities"
    assert fk.column.name == "id"
    assert fk.ondelete == "CASCADE"


def test_kev_flag_has_fk_to_vulnerability_with_cascade() -> None:
    from libs.common.db.models import KevFlag

    fks = list(KevFlag.__table__.columns["vuln_id"].foreign_keys)
    assert len(fks) == 1
    fk = fks[0]
    assert fk.column.table.name == "vulnerabilities"
    assert fk.column.name == "id"
    assert fk.ondelete == "CASCADE"


# ---------------------------------------------------------------------------
# 8. Vulnerability has cvss_scores (list) and kev_flag (scalar) relationships.
# ---------------------------------------------------------------------------
def test_vulnerability_has_enrichment_relationships() -> None:
    from sqlalchemy import inspect

    from libs.common.db.models import Vulnerability

    mapper = inspect(Vulnerability)
    rel_names = {rel.key for rel in mapper.relationships}
    assert {"cvss_scores", "kev_flag"}.issubset(rel_names)


def test_vulnerability_cvss_scores_is_list_relationship() -> None:
    from sqlalchemy import inspect

    from libs.common.db.models import Vulnerability

    mapper = inspect(Vulnerability)
    rels = {rel.key: rel for rel in mapper.relationships}
    cvss_rel = rels["cvss_scores"]
    # uselist=True for a collection
    assert cvss_rel.uselist is True
    cascade = cvss_rel.cascade
    assert cascade.delete_orphan
    assert cascade.delete


def test_vulnerability_kev_flag_is_scalar_relationship() -> None:
    from sqlalchemy import inspect

    from libs.common.db.models import Vulnerability

    mapper = inspect(Vulnerability)
    rels = {rel.key: rel for rel in mapper.relationships}
    kev_rel = rels["kev_flag"]
    # uselist=False — scalar relationship
    assert kev_rel.uselist is False
    cascade = kev_rel.cascade
    assert cascade.delete_orphan
    assert cascade.delete
