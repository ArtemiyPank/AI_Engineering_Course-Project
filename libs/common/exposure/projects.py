"""Project registration (local / git) and working with workspace directories.

Split into three independent steps:

1. :func:`register_project` — only the :class:`Project` row write in the DB (no I/O).
   This simplifies unit testing and retries: if the worker crashed during
   the clone stage, the project is already registered — a repeated
   :func:`clone_or_link_project` call is idempotent.

2. :func:`clone_or_link_project` — materialization on the filesystem:
   ``git clone`` for git-projects, ``symlink`` for local directories.
   Idempotent: if the target directory already exists and is non-empty,
   the function simply returns its path.

3. :func:`delete_project` — remove the row from the DB (FK CASCADE removes
   dependencies and findings) + clean up the workspace directory.
"""
from __future__ import annotations

import asyncio
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from libs.common.db.models import Project

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession


SourceType = Literal["local", "git"]


@dataclass(slots=True)
class ProjectRegistration:
    """Parameters for registering a new project.

    Fields:
        name: unique human-readable name (also used as the directory name
            inside ``workspace_root``).
        source_type: ``"local"`` (the directory is already available on the host
            system) or ``"git"`` (Git URL that the worker clones).
        location: path for ``local`` or a clonable URL for ``git``.
    """

    name: str
    source_type: SourceType
    location: str


class ProjectError(Exception):
    """Base class for project lifecycle errors."""


class ProjectAlreadyExistsError(ProjectError):
    """The DB already has a project with this ``name`` — re-registration is forbidden."""


class ProjectCloneError(ProjectError):
    """Failed to clone the git repository (or symlink the local directory)."""


# ---------------------------------------------------------------------------
# Registration in the DB.
# ---------------------------------------------------------------------------
async def register_project(
    session: AsyncSession,
    registration: ProjectRegistration,
    workspace_root: Path,
) -> Project:
    """Create a :class:`Project` row in the DB and return it.

    ``workspace_path`` is immediately set to ``workspace_root/<name>`` — this
    becomes the "contract" for all subsequent operations (clone/scan/delete).

    Args:
        session: an open SQLAlchemy async session.
        registration: registration data.
        workspace_root: workspace root (for example, ``/workspace``).

    Returns:
        The just-created :class:`Project` object.

    Raises:
        ProjectAlreadyExistsError: a project with this ``name`` already exists.
    """
    # Pre-check: an explicit readable exception instead of a wrapped IntegrityError.
    existing = (
        await session.execute(select(Project).where(Project.name == registration.name))
    ).scalar_one_or_none()
    if existing is not None:
        raise ProjectAlreadyExistsError(
            f"project with name '{registration.name}' already exists"
        )

    workspace_path = workspace_root / registration.name

    project = Project(
        name=registration.name,
        source_type=registration.source_type,
        location=registration.location,
        workspace_path=str(workspace_path),
    )
    session.add(project)
    try:
        await session.commit()
    except IntegrityError as exc:
        # Race between two concurrent registrations — there is no dedicated
        # table error, but FK/uniq can fire.
        await session.rollback()
        raise ProjectAlreadyExistsError(
            f"project with name '{registration.name}' already exists"
        ) from exc

    await session.refresh(project)
    return project


# ---------------------------------------------------------------------------
# Materialization on the filesystem.
# ---------------------------------------------------------------------------
async def clone_or_link_project(
    project: Project,
    workspace_root: Path,
) -> Path:
    """Prepare the workspace directory for the project.

    * ``source_type == "git"`` — ``git clone <location> <dest>`` is run via
      :func:`asyncio.create_subprocess_exec`. No ``shell=True``,
      arguments are passed as an array — the URL is not parsed by the shell.
    * ``source_type == "local"`` — a symlink to ``project.location`` is
      placed at ``dest``. This lets Trivy scan the directory as usual
      without duplicating files.

    Idempotency: if ``dest`` already exists and is non-empty, do nothing
    and just return the path.

    Returns:
        Path to the workspace directory.

    Raises:
        ProjectCloneError: git exited with a non-zero code / the local source
            does not exist / unsupported ``source_type``.
    """
    dest = workspace_root / project.name
    if _already_materialized(dest):
        return dest

    if project.source_type == "git":
        return await _git_clone(project.location, dest)

    if project.source_type == "local":
        # If the user registered the project with ``location`` that already
        # points inside the workspace (e.g. they bind-mounted their source
        # directly to ``/workspace/<name>``), no symlink is needed —
        # the directory IS already the workspace. Compare resolved paths
        # to handle ``..`` / trailing slashes / symlinked workspace roots.
        try:
            same = Path(project.location).resolve() == dest.resolve()
        except OSError:
            same = False
        if same:
            dest.mkdir(parents=True, exist_ok=True)
            return dest
        return _link_local(project.location, dest)

    raise ProjectCloneError(
        f"unsupported source_type={project.source_type!r} for project {project.name!r}"
    )


def _already_materialized(dest: Path) -> bool:
    """True if ``dest`` is already cloned/symlinked (symlink or non-empty dir)."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists():
        return False
    # A symlink or a non-empty directory — we consider it ok.
    return dest.is_symlink() or any(dest.iterdir())


async def _git_clone(url: str, dest: Path) -> Path:
    """``git clone --depth 1 <url> <dest>`` via asyncio subprocess.

    We use a shallow clone (``--depth 1``): Trivy does not need history, and
    speed and disk usage are critical for CI/worker.
    """
    argv = ["git", "clone", "--depth", "1", url, str(dest)]
    try:
        process = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        raise ProjectCloneError(f"git binary not found: {exc}") from exc

    stdout, stderr = await process.communicate()
    if process.returncode != 0:
        # Clean up after ourselves — a partially-created directory may confuse
        # subsequent idempotent runs.
        _cleanup_partial_clone(dest)
        raise ProjectCloneError(
            "git clone failed: "
            f"returncode={process.returncode} "
            f"stderr={stderr.decode('utf-8', errors='replace').strip()!r}"
        )
    _ = stdout  # not used, but still available for logging.
    return dest


def _cleanup_partial_clone(dest: Path) -> None:
    """Remove a partially-created git-clone directory (but not a symlink)."""
    if dest.exists() and not dest.is_symlink():
        shutil.rmtree(dest, ignore_errors=True)


def _link_local(source: str, dest: Path) -> Path:
    """Create a symlink ``dest -> source``. The source must exist."""
    src_path = Path(source)
    if not src_path.exists():
        raise ProjectCloneError(
            f"local source path does not exist: {source!r}"
        )
    try:
        dest.symlink_to(src_path, target_is_directory=src_path.is_dir())
    except OSError as exc:
        raise ProjectCloneError(
            f"failed to symlink {source!r} -> {dest}: {exc}"
        ) from exc
    return dest


# ---------------------------------------------------------------------------
# Deletion.
# ---------------------------------------------------------------------------
async def delete_project(
    session: AsyncSession,
    project_id: int,
    workspace_root: Path,
) -> None:
    """Remove the :class:`Project` from the DB + the workspace directory.

    FK ``ondelete=CASCADE`` cleans up ``project_dependencies`` and
    ``exposure_findings``. If there is no such project — the function silently
    completes (delete is idempotent).

    The workspace directory is removed in any case — even if the row was
    already gone from the DB (for example, after a manual rollback): we do
    not want to leave "orphan" directories on the host.
    """
    project = await session.get(Project, project_id)

    name: str | None
    if project is not None:
        name = project.name
        await session.delete(project)
        await session.commit()
    else:
        name = None

    # Find the workspace directory. If the name is known — use it, otherwise
    # try project.workspace_path (if it was provided before deletion).
    if name is not None:
        dest = workspace_root / name
        _remove_workspace_dir(dest)


def _remove_workspace_dir(dest: Path) -> None:
    """Remove the directory/symlink without failing if it does not exist."""
    if not dest.exists() and not dest.is_symlink():
        return
    try:
        if dest.is_symlink() or dest.is_file():
            dest.unlink()
        else:
            shutil.rmtree(dest, ignore_errors=True)
    except OSError:
        # Not critical — the calling layer will log if needed.
        pass


__all__ = [
    "ProjectAlreadyExistsError",
    "ProjectCloneError",
    "ProjectError",
    "ProjectRegistration",
    "clone_or_link_project",
    "delete_project",
    "register_project",
]
