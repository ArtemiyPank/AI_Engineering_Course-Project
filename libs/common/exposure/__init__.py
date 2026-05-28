"""Public API of the exposure-analyzer package.

Contents:

* :func:`register_project`, :func:`clone_or_link_project`, :func:`delete_project`
  and accompanying exceptions for project registration/deletion.
* :func:`analyze_project` + :class:`ExposureStats` — the main entry point for
  running Trivy and persisting dependencies/findings into the DB.
"""
from __future__ import annotations

from libs.common.exposure.analyze import ExposureStats, analyze_project
from libs.common.exposure.projects import (
    ProjectAlreadyExistsError,
    ProjectCloneError,
    ProjectError,
    ProjectRegistration,
    clone_or_link_project,
    delete_project,
    register_project,
)

__all__ = [
    "ExposureStats",
    "ProjectAlreadyExistsError",
    "ProjectCloneError",
    "ProjectError",
    "ProjectRegistration",
    "analyze_project",
    "clone_or_link_project",
    "delete_project",
    "register_project",
]
