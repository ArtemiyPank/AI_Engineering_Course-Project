"""Unit tests for libs.common.db.models.

We verify SQLAlchemy metadata without a live DB: table names, columns,
primary/foreign keys, indexes and relationships.
"""
from __future__ import annotations

import pytest


# ---------------------------------------------------------------------------
# 1. Import without errors.
# ---------------------------------------------------------------------------
def test_models_module_imports() -> None:
    """All major classes import from libs.common.db.models."""
    from libs.common.db.models import (
        Base,
        Vulnerability,
        VulnerabilityHistory,
        VulnerabilitySource,
    )

    assert Base is not None
    assert Vulnerability is not None
    assert VulnerabilityHistory is not None
    assert VulnerabilitySource is not None


# ---------------------------------------------------------------------------
# 2. Base.metadata contains exactly three tables with the correct names.
# ---------------------------------------------------------------------------
def test_metadata_contains_expected_tables() -> None:
    from libs.common.db.models import Base

    expected = {"vulnerabilities", "vulnerability_history", "vulnerability_sources"}
    assert expected.issubset(set(Base.metadata.tables.keys()))


def test_tablenames_match_contract() -> None:
    from libs.common.db.models import (
        Vulnerability,
        VulnerabilityHistory,
        VulnerabilitySource,
    )

    assert Vulnerability.__tablename__ == "vulnerabilities"
    assert VulnerabilityHistory.__tablename__ == "vulnerability_history"
    assert VulnerabilitySource.__tablename__ == "vulnerability_sources"


# ---------------------------------------------------------------------------
# 3. Vulnerability columns.
# ---------------------------------------------------------------------------
def test_vulnerability_columns_present() -> None:
    from libs.common.db.models import Vulnerability

    cols = set(Vulnerability.__table__.columns.keys())
    expected_cols = {
        "id",
        "aliases",
        "summary",
        "details",
        "severity_raw",
        "published_at",
        "modified_at",
        "first_seen_at",
        "last_seen_at",
        "priority_bump_until",
        "raw",
    }
    assert expected_cols.issubset(cols), f"missing columns: {expected_cols - cols}"


def test_vulnerability_id_is_primary_key() -> None:
    from libs.common.db.models import Vulnerability

    pk_cols = [c.name for c in Vulnerability.__table__.primary_key.columns]
    assert pk_cols == ["id"]


def test_vulnerability_modified_at_is_indexed() -> None:
    """modified_at is used for incremental syncs -> it must be indexed."""
    from libs.common.db.models import Vulnerability

    modified_col = Vulnerability.__table__.columns["modified_at"]
    assert modified_col.index is True, "modified_at must have index=True"
    assert modified_col.nullable is False


def test_vulnerability_raw_is_not_nullable() -> None:
    from libs.common.db.models import Vulnerability

    assert Vulnerability.__table__.columns["raw"].nullable is False


# ---------------------------------------------------------------------------
# 4. FK vulnerability_history.vuln_id -> vulnerabilities.id with CASCADE.
# ---------------------------------------------------------------------------
def test_history_has_fk_to_vulnerability_with_cascade() -> None:
    from libs.common.db.models import VulnerabilityHistory

    fks = list(VulnerabilityHistory.__table__.columns["vuln_id"].foreign_keys)
    assert len(fks) == 1
    fk = fks[0]
    assert fk.column.table.name == "vulnerabilities"
    assert fk.column.name == "id"
    assert fk.ondelete == "CASCADE"


def test_history_has_content_hash_indexed() -> None:
    from libs.common.db.models import VulnerabilityHistory

    col = VulnerabilityHistory.__table__.columns["content_hash"]
    assert col.index is True
    assert col.nullable is False


def test_history_primary_key_is_id() -> None:
    from libs.common.db.models import VulnerabilityHistory

    pk_cols = [c.name for c in VulnerabilityHistory.__table__.primary_key.columns]
    assert pk_cols == ["id"]


# ---------------------------------------------------------------------------
# 5. Composite PK of vulnerability_sources.
# ---------------------------------------------------------------------------
def test_sources_has_composite_primary_key() -> None:
    from libs.common.db.models import VulnerabilitySource

    pk_cols = {c.name for c in VulnerabilitySource.__table__.primary_key.columns}
    assert pk_cols == {"vuln_id", "source"}


def test_sources_has_fk_to_vulnerability_with_cascade() -> None:
    from libs.common.db.models import VulnerabilitySource

    fks = list(VulnerabilitySource.__table__.columns["vuln_id"].foreign_keys)
    assert len(fks) == 1
    fk = fks[0]
    assert fk.column.table.name == "vulnerabilities"
    assert fk.column.name == "id"
    assert fk.ondelete == "CASCADE"


# ---------------------------------------------------------------------------
# 6. Vulnerability relationships.
# ---------------------------------------------------------------------------
def test_vulnerability_has_history_and_sources_relationships() -> None:
    from sqlalchemy import inspect

    from libs.common.db.models import Vulnerability

    mapper = inspect(Vulnerability)
    rel_names = {rel.key for rel in mapper.relationships}
    assert {"history", "sources"}.issubset(rel_names)


def test_vulnerability_relationships_cascade_delete_orphan() -> None:
    from sqlalchemy import inspect

    from libs.common.db.models import Vulnerability

    mapper = inspect(Vulnerability)
    rels = {rel.key: rel for rel in mapper.relationships}
    # cascade includes delete-orphan
    for key in ("history", "sources"):
        cascade = rels[key].cascade
        assert cascade.delete_orphan, f"relationship {key} must have delete-orphan"
        assert cascade.delete, f"relationship {key} must have delete"


# ---------------------------------------------------------------------------
# 7. Session module — public API.
# ---------------------------------------------------------------------------
def test_session_module_exposes_expected_callables() -> None:
    """libs.common.db.session must export get_engine/get_sessionmaker/get_session."""
    from libs.common.db import session

    assert callable(session.get_engine)
    assert callable(session.get_sessionmaker)
    assert callable(session.get_session)


def test_get_engine_returns_async_engine(monkeypatch: pytest.MonkeyPatch) -> None:
    """get_engine() returns AsyncEngine and caches the result."""
    from sqlalchemy.ext.asyncio import AsyncEngine

    from libs.common.config import get_settings
    from libs.common.db import session

    # Reset all caches so tests do not poison each other.
    get_settings.cache_clear()
    session.reset_engine_cache()

    engine = session.get_engine()
    try:
        assert isinstance(engine, AsyncEngine)
        engine2 = session.get_engine()
        assert engine is engine2  # cached
    finally:
        session.reset_engine_cache()
        get_settings.cache_clear()


def test_get_sessionmaker_returns_async_sessionmaker() -> None:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from libs.common.config import get_settings
    from libs.common.db import session

    get_settings.cache_clear()
    session.reset_engine_cache()

    try:
        maker = session.get_sessionmaker()
        assert isinstance(maker, async_sessionmaker)
        # expire_on_commit=False — important for the FastAPI dep so the object
        # stays usable after commit.
        assert maker.kw.get("expire_on_commit") is False
        s = maker()
        assert isinstance(s, AsyncSession)
    finally:
        session.reset_engine_cache()
        get_settings.cache_clear()
