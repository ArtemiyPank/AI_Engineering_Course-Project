"""Integration tests for TrivyRunner.

Run a real ``trivy`` against a local fixture directory. On CI without
the binary installed (or with a CI variable that lacks Trivy in PATH)
the tests skip — detected via ``shutil.which("trivy")``.

Marker: ``integration``.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures"
SAMPLE_PROJECT = FIXTURE_DIR / "trivy_sample_project"

trivy_required = pytest.mark.skipif(
    shutil.which("trivy") is None,
    reason="trivy binary not installed in PATH",
)


@pytest.mark.integration
@trivy_required
@pytest.mark.asyncio
async def test_real_trivy_version_returns_version_string() -> None:
    """`trivy --version` prints a block that contains 'Version'."""
    from libs.common.trivy.runner import TrivyRunner

    runner = TrivyRunner()
    out = await runner.version()
    assert "Version" in out


@pytest.mark.integration
@trivy_required
@pytest.mark.asyncio
async def test_real_trivy_scan_fs_finds_lodash_cve() -> None:
    """`trivy fs` on the lodash@4.17.0 fixture must find at least one vulnerability."""
    from libs.common.trivy.runner import TrivyRunner

    assert SAMPLE_PROJECT.is_dir(), "sample project fixture missing"

    runner = TrivyRunner(timeout=300.0)
    report = await runner.scan_fs(SAMPLE_PROJECT)

    vulns = list(report.iter_vulnerabilities())
    assert vulns, "trivy should detect at least one vulnerability in lodash@4.17.0"
    # at least one package — lodash
    pkg_names = {v.PkgName.lower() for _eco, v, _t in vulns}
    assert "lodash" in pkg_names
