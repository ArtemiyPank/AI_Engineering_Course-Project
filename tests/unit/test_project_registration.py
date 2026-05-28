"""Unit tests for project registration and workspace materialization.

The session is mocked; the subprocess for ``git clone`` is mocked too.
The filesystem is the pytest ``tmp_path`` fixture.
"""
from __future__ import annotations

import inspect
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from libs.common.exposure import (
    ProjectAlreadyExistsError,
    ProjectCloneError,
    ProjectRegistration,
    clone_or_link_project,
    delete_project,
    register_project,
)


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------
def _make_session(
    existing: object | None = None,
    refresh_returns: object | None = None,
) -> MagicMock:
    """Session mock: ``execute`` for the select pre-check, ``commit``/``refresh`` — async mocks.

    ``existing`` controls what ``scalar_one_or_none`` returns on the pre-check —
    if there is a conflict, ``existing`` is returned, otherwise None.
    """
    session = MagicMock()
    select_result = MagicMock()
    select_result.scalar_one_or_none = MagicMock(return_value=existing)
    session.execute = AsyncMock(return_value=select_result)
    session.add = MagicMock()
    session.commit = AsyncMock()
    session.refresh = AsyncMock(side_effect=lambda obj: None)
    session.delete = AsyncMock()
    session.get = AsyncMock(return_value=refresh_returns)
    session.rollback = AsyncMock()
    return session


def _make_project(
    *,
    project_id: int = 1,
    name: str = "demo",
    source_type: str = "git",
    location: str = "https://example.com/repo.git",
    workspace_path: str | None = None,
):
    return SimpleNamespace(
        id=project_id,
        name=name,
        source_type=source_type,
        location=location,
        workspace_path=workspace_path,
    )


# ---------------------------------------------------------------------------
# register_project
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_register_project_creates_and_returns_project(tmp_path: Path) -> None:
    """Registration writes the project into the DB and returns it."""
    session = _make_session(existing=None)
    registration = ProjectRegistration(
        name="demo-app",
        source_type="git",
        location="https://example.com/repo.git",
    )

    proj = await register_project(session, registration, tmp_path)

    assert proj.name == "demo-app"
    assert proj.source_type == "git"
    assert proj.location == "https://example.com/repo.git"
    # workspace_path is immediately set to workspace_root/name
    assert proj.workspace_path == str(tmp_path / "demo-app")
    session.add.assert_called_once()
    session.commit.assert_awaited_once()


@pytest.mark.asyncio
async def test_register_project_raises_when_name_taken(tmp_path: Path) -> None:
    """A name conflict — ProjectAlreadyExistsError, no commit."""
    existing = _make_project(name="demo-app")
    session = _make_session(existing=existing)
    registration = ProjectRegistration(
        name="demo-app",
        source_type="git",
        location="https://example.com/repo.git",
    )

    with pytest.raises(ProjectAlreadyExistsError):
        await register_project(session, registration, tmp_path)

    session.add.assert_not_called()
    session.commit.assert_not_awaited()


@pytest.mark.asyncio
async def test_register_project_translates_integrity_error(tmp_path: Path) -> None:
    """Race condition: the pre-check passed, but commit failed with IntegrityError -> translation."""
    from sqlalchemy.exc import IntegrityError

    session = _make_session(existing=None)
    session.commit = AsyncMock(
        side_effect=IntegrityError("INSERT", params=None, orig=Exception("dup"))
    )

    registration = ProjectRegistration(
        name="demo-app",
        source_type="local",
        location="/tmp/demo",
    )
    with pytest.raises(ProjectAlreadyExistsError):
        await register_project(session, registration, tmp_path)
    session.rollback.assert_awaited_once()


# ---------------------------------------------------------------------------
# clone_or_link_project — git
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_clone_or_link_project_git_invokes_git_clone(tmp_path: Path) -> None:
    """For git we run ``git clone --depth 1 <url> <dest>`` via subprocess."""
    project = _make_project(
        source_type="git",
        location="https://example.com/repo.git",
    )

    proc = MagicMock()
    proc.returncode = 0
    proc.communicate = AsyncMock(return_value=(b"", b""))

    with patch(
        "libs.common.exposure.projects.asyncio.create_subprocess_exec",
        new=AsyncMock(return_value=proc),
    ) as create_mock:
        dest = await clone_or_link_project(project, tmp_path)

    args, _ = create_mock.call_args
    assert args[0] == "git"
    assert args[1] == "clone"
    assert "--depth" in args
    assert args[-2] == "https://example.com/repo.git"
    assert args[-1] == str(tmp_path / "demo")
    assert dest == tmp_path / "demo"


@pytest.mark.asyncio
async def test_clone_or_link_project_git_failure_raises_clone_error(
    tmp_path: Path,
) -> None:
    """Non-zero returncode -> ProjectCloneError, the partial directory is cleaned up."""
    project = _make_project(source_type="git", location="https://example.com/repo.git")

    proc = MagicMock()
    proc.returncode = 128
    proc.communicate = AsyncMock(
        return_value=(b"", b"fatal: not a git repository\n")
    )

    with (
        patch(
            "libs.common.exposure.projects.asyncio.create_subprocess_exec",
            new=AsyncMock(return_value=proc),
        ),
        pytest.raises(ProjectCloneError) as exc_info,
    ):
        await clone_or_link_project(project, tmp_path)

    assert "git clone failed" in str(exc_info.value)


@pytest.mark.asyncio
async def test_clone_or_link_project_git_idempotent_when_dest_exists(
    tmp_path: Path,
) -> None:
    """If the destination is already non-empty — clone is not launched."""
    project = _make_project(source_type="git", location="https://example.com/repo.git")
    dest = tmp_path / "demo"
    dest.mkdir()
    (dest / ".git").mkdir()  # simulate an already-cloned project

    with patch(
        "libs.common.exposure.projects.asyncio.create_subprocess_exec",
        new=AsyncMock(),
    ) as create_mock:
        out = await clone_or_link_project(project, tmp_path)

    create_mock.assert_not_called()
    assert out == dest


# ---------------------------------------------------------------------------
# clone_or_link_project — local
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_clone_or_link_project_local_creates_symlink(tmp_path: Path) -> None:
    """For local, a symlink workspace/<name> -> location is created."""
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    (source_dir / "file.txt").write_text("hello")

    workspace = tmp_path / "ws"
    project = _make_project(
        source_type="local",
        location=str(source_dir),
        name="demo",
    )

    dest = await clone_or_link_project(project, workspace)

    assert dest == workspace / "demo"
    assert dest.is_symlink()
    assert (dest / "file.txt").read_text() == "hello"


@pytest.mark.asyncio
async def test_clone_or_link_project_local_missing_source_raises(
    tmp_path: Path,
) -> None:
    """Non-existent local source -> ProjectCloneError."""
    project = _make_project(
        source_type="local",
        location=str(tmp_path / "does-not-exist"),
    )
    with pytest.raises(ProjectCloneError):
        await clone_or_link_project(project, tmp_path / "ws")


@pytest.mark.asyncio
async def test_clone_or_link_project_unsupported_source_type_raises(
    tmp_path: Path,
) -> None:
    project = _make_project(source_type="svn", location="svn://x")
    with pytest.raises(ProjectCloneError):
        await clone_or_link_project(project, tmp_path)


# ---------------------------------------------------------------------------
# delete_project
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_delete_project_removes_db_record_and_workspace_dir(
    tmp_path: Path,
) -> None:
    """delete_project: session.delete(project) + commit + removal of the workspace dir."""
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "demo").mkdir()
    (workspace / "demo" / "file.txt").write_text("x")

    project = _make_project(name="demo", project_id=42)
    session = _make_session(refresh_returns=project)

    await delete_project(session, 42, workspace)

    session.delete.assert_awaited_once_with(project)
    session.commit.assert_awaited_once()
    assert not (workspace / "demo").exists()


@pytest.mark.asyncio
async def test_delete_project_silent_when_project_missing(tmp_path: Path) -> None:
    """If the project is not in the DB — the function returns silently without failing."""
    session = _make_session(refresh_returns=None)
    # Must not commit and must not fail.
    await delete_project(session, 999, tmp_path)
    session.delete.assert_not_awaited()
    session.commit.assert_not_awaited()


@pytest.mark.asyncio
async def test_delete_project_handles_symlink_workspace(tmp_path: Path) -> None:
    """If workspace is a symlink (for local projects), we need unlink, not rmtree."""
    workspace = tmp_path / "ws"
    workspace.mkdir()
    source = tmp_path / "src"
    source.mkdir()
    (source / "f.txt").write_text("keep me")
    (workspace / "demo").symlink_to(source, target_is_directory=True)

    project = _make_project(name="demo", project_id=7)
    session = _make_session(refresh_returns=project)

    await delete_project(session, 7, workspace)

    # The symlink is gone, but the source directory is intact.
    assert not (workspace / "demo").exists()
    assert (source / "f.txt").exists()


# ---------------------------------------------------------------------------
# Smoke: subprocess fallback (FileNotFoundError → ProjectCloneError).
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_clone_or_link_project_git_binary_missing(tmp_path: Path) -> None:
    project = _make_project(source_type="git", location="https://example.com/x.git")

    with (
        patch(
            "libs.common.exposure.projects.asyncio.create_subprocess_exec",
            new=AsyncMock(side_effect=FileNotFoundError("git not found")),
        ),
        pytest.raises(ProjectCloneError),
    ):
        await clone_or_link_project(project, tmp_path)


# ---------------------------------------------------------------------------
# ProjectRegistration sanity.
# ---------------------------------------------------------------------------
def test_project_registration_dataclass_fields() -> None:
    r = ProjectRegistration(name="x", source_type="local", location="/y")
    assert r.name == "x"
    assert r.source_type == "local"
    assert r.location == "/y"


# Guarantee that register_project is a coroutine.
def test_register_project_is_coroutine_function() -> None:
    assert inspect.iscoroutinefunction(register_project)
