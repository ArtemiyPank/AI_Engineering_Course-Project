"""Async wrapper around the Trivy CLI and related exceptions.

Convenient to import from ``libs.common.trivy``:

    from libs.common.trivy import TrivyError, TrivyRunner
"""
from __future__ import annotations

from libs.common.trivy.runner import TrivyError, TrivyRunner

__all__ = ["TrivyError", "TrivyRunner"]
