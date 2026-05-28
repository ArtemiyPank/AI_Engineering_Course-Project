"""Unit tests for the Phase 4 models: Project / ProjectDependency / ExposureFinding.

We verify SQLAlchemy metadata without a live DB: table names, columns,
PK / FK with the correct ondelete, UNIQUE constraints, indexes and
relationships (including the back-reference on Vulnerability).
"""
from __future__ import annotations


# ---------------------------------------------------------------------------
# 1. Import without errors.
# ---------------------------------------------------------------------------
def test_project_models_import() -> None:
    """Project, ProjectDependency, ExposureFinding import from libs.common.db.models."""
    from libs.common.db.models import ExposureFinding, Project, ProjectDependency

    assert Project is not None
    assert ProjectDependency is not None
    assert ExposureFinding is not None


# ---------------------------------------------------------------------------
# 2. Base.metadata.tables contains the new tables.
# ---------------------------------------------------------------------------
def test_metadata_contains_exposure_tables() -> None:
    from libs.common.db.models import Base

    expected = {"projects", "project_dependencies", "exposure_findings"}
    assert expected.issubset(set(Base.metadata.tables.keys()))


# ---------------------------------------------------------------------------
# 3. Table names match the contract.
# ---------------------------------------------------------------------------
def test_project_tablenames() -> None:
    from libs.common.db.models import ExposureFinding, Project, ProjectDependency

    assert Project.__tablename__ == "projects"
    assert ProjectDependency.__tablename__ == "project_dependencies"
    assert ExposureFinding.__tablename__ == "exposure_findings"


# ---------------------------------------------------------------------------
# 4. Project: columns, PK, UNIQUE on name.
# ---------------------------------------------------------------------------
def test_project_columns_present() -> None:
    from libs.common.db.models import Project

    cols = set(Project.__table__.columns.keys())
    expected = {
        "id",
        "name",
        "source_type",
        "location",
        "workspace_path",
        "created_at",
        "last_scanned_at",
    }
    assert expected.issubset(cols), f"missing: {expected - cols}"


def test_project_primary_key_is_id() -> None:
    from libs.common.db.models import Project

    pk_cols = [c.name for c in Project.__table__.primary_key.columns]
    assert pk_cols == ["id"]


def test_project_name_is_unique_and_not_nullable() -> None:
    from libs.common.db.models import Project

    name_col = Project.__table__.columns["name"]
    assert name_col.nullable is False
    assert name_col.unique is True


def test_project_required_columns_not_nullable() -> None:
    from libs.common.db.models import Project

    cols = Project.__table__.columns
    assert cols["name"].nullable is False
    assert cols["source_type"].nullable is False
    assert cols["location"].nullable is False


def test_project_workspace_path_and_last_scanned_nullable() -> None:
    from libs.common.db.models import Project

    cols = Project.__table__.columns
    assert cols["workspace_path"].nullable is True
    assert cols["last_scanned_at"].nullable is True


# ---------------------------------------------------------------------------
# 5. ProjectDependency: columns, PK, FK with CASCADE, UNIQUE.
# ---------------------------------------------------------------------------
def test_project_dependency_columns_present() -> None:
    from libs.common.db.models import ProjectDependency

    cols = set(ProjectDependency.__table__.columns.keys())
    expected = {
        "id",
        "project_id",
        "ecosystem",
        "package",
        "version",
        "manifest_path",
        "detected_at",
    }
    assert expected.issubset(cols), f"missing: {expected - cols}"


def test_project_dependency_primary_key_is_id() -> None:
    from libs.common.db.models import ProjectDependency

    pk_cols = [c.name for c in ProjectDependency.__table__.primary_key.columns]
    assert pk_cols == ["id"]


def test_project_dependency_fk_project_cascade() -> None:
    from libs.common.db.models import ProjectDependency

    fks = list(ProjectDependency.__table__.columns["project_id"].foreign_keys)
    assert len(fks) == 1
    fk = fks[0]
    assert fk.column.table.name == "projects"
    assert fk.column.name == "id"
    assert fk.ondelete == "CASCADE"


def test_project_dependency_project_id_indexed() -> None:
    from libs.common.db.models import ProjectDependency

    col = ProjectDependency.__table__.columns["project_id"]
    assert col.index is True


def test_project_dependency_has_unique_constraint() -> None:
    """UNIQUE (project_id, ecosystem, package, version, manifest_path)."""
    from sqlalchemy import UniqueConstraint

    from libs.common.db.models import ProjectDependency

    expected = {"project_id", "ecosystem", "package", "version", "manifest_path"}
    uniques = [
        {c.name for c in ct.columns}
        for ct in ProjectDependency.__table__.constraints
        if isinstance(ct, UniqueConstraint)
    ]
    assert expected in uniques, f"UNIQUE {expected} not found, got {uniques}"


# ---------------------------------------------------------------------------
# 6. ExposureFinding: columns, PK, FKs with different ondelete, UNIQUE.
# ---------------------------------------------------------------------------
def test_exposure_finding_columns_present() -> None:
    from libs.common.db.models import ExposureFinding

    cols = set(ExposureFinding.__table__.columns.keys())
    expected = {
        "id",
        "project_id",
        "vuln_id",
        "dependency_id",
        "status",
        "detected_at",
        "resolved_at",
    }
    assert expected.issubset(cols), f"missing: {expected - cols}"


def test_exposure_finding_primary_key_is_id() -> None:
    from libs.common.db.models import ExposureFinding

    pk_cols = [c.name for c in ExposureFinding.__table__.primary_key.columns]
    assert pk_cols == ["id"]


def test_exposure_finding_fk_project_cascade() -> None:
    from libs.common.db.models import ExposureFinding

    fks = list(ExposureFinding.__table__.columns["project_id"].foreign_keys)
    assert len(fks) == 1
    fk = fks[0]
    assert fk.column.table.name == "projects"
    assert fk.column.name == "id"
    assert fk.ondelete == "CASCADE"


def test_exposure_finding_fk_vulnerability_cascade() -> None:
    from libs.common.db.models import ExposureFinding

    fks = list(ExposureFinding.__table__.columns["vuln_id"].foreign_keys)
    assert len(fks) == 1
    fk = fks[0]
    assert fk.column.table.name == "vulnerabilities"
    assert fk.column.name == "id"
    assert fk.ondelete == "CASCADE"


def test_exposure_finding_dependency_id_set_null_and_nullable() -> None:
    from libs.common.db.models import ExposureFinding

    dep_col = ExposureFinding.__table__.columns["dependency_id"]
    assert dep_col.nullable is True
    fks = list(dep_col.foreign_keys)
    assert len(fks) == 1
    fk = fks[0]
    assert fk.column.table.name == "project_dependencies"
    assert fk.column.name == "id"
    assert fk.ondelete == "SET NULL"


def test_exposure_finding_project_and_vuln_indexed() -> None:
    from libs.common.db.models import ExposureFinding

    cols = ExposureFinding.__table__.columns
    assert cols["project_id"].index is True
    assert cols["vuln_id"].index is True


def test_exposure_finding_status_default_open() -> None:
    from libs.common.db.models import ExposureFinding

    status = ExposureFinding.__table__.columns["status"]
    assert status.nullable is False
    assert status.server_default is not None
    rendered = str(status.server_default.arg) if hasattr(status.server_default, "arg") else ""
    assert "open" in rendered


def test_exposure_finding_has_unique_constraint() -> None:
    """UNIQUE (project_id, vuln_id, dependency_id)."""
    from sqlalchemy import UniqueConstraint

    from libs.common.db.models import ExposureFinding

    expected = {"project_id", "vuln_id", "dependency_id"}
    uniques = [
        {c.name for c in ct.columns}
        for ct in ExposureFinding.__table__.constraints
        if isinstance(ct, UniqueConstraint)
    ]
    assert expected in uniques, f"UNIQUE {expected} not found, got {uniques}"


# ---------------------------------------------------------------------------
# 7. Relationships.
# ---------------------------------------------------------------------------
def test_project_has_dependencies_and_findings_relationships() -> None:
    from sqlalchemy import inspect

    from libs.common.db.models import Project

    mapper = inspect(Project)
    rel_names = {rel.key for rel in mapper.relationships}
    assert {"dependencies", "findings"}.issubset(rel_names)


def test_project_relationships_cascade_delete_orphan() -> None:
    from sqlalchemy import inspect

    from libs.common.db.models import Project

    mapper = inspect(Project)
    rels = {rel.key: rel for rel in mapper.relationships}
    for key in ("dependencies", "findings"):
        cascade = rels[key].cascade
        assert cascade.delete_orphan, f"{key} must have delete-orphan"
        assert cascade.delete, f"{key} must have delete"


def test_project_dependency_has_project_and_findings_relationships() -> None:
    from sqlalchemy import inspect

    from libs.common.db.models import ProjectDependency

    mapper = inspect(ProjectDependency)
    rel_names = {rel.key for rel in mapper.relationships}
    assert {"project", "findings"}.issubset(rel_names)


def test_exposure_finding_relationships() -> None:
    from sqlalchemy import inspect

    from libs.common.db.models import ExposureFinding

    mapper = inspect(ExposureFinding)
    rel_names = {rel.key for rel in mapper.relationships}
    assert {"project", "vulnerability", "dependency"}.issubset(rel_names)


def test_vulnerability_has_exposure_findings_relationship() -> None:
    """Back-reference to ExposureFinding from the Vulnerability side."""
    from sqlalchemy import inspect

    from libs.common.db.models import Vulnerability

    mapper = inspect(Vulnerability)
    rel_names = {rel.key for rel in mapper.relationships}
    assert "exposure_findings" in rel_names


# ---------------------------------------------------------------------------
# 8. __all__ is updated.
# ---------------------------------------------------------------------------
def test_project_models_in_module_all() -> None:
    from libs.common.db import models

    for name in ("Project", "ProjectDependency", "ExposureFinding"):
        assert name in models.__all__, f"{name} not in __all__"
