"""Unit tests for the Trivy schemas and the async wrapper around the CLI.

The style matches ``test_osv_client.py``: pydantic schemas + AsyncMock for
external interactions (subprocess), without a real ``trivy`` on the system.
"""
from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures"


# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------
def test_trivy_report_parses_minimal_payload() -> None:
    """Minimal valid report — a single empty Result."""
    from libs.common.schemas.trivy import TrivyReport

    payload = {
        "SchemaVersion": 2,
        "ArtifactName": "/workspace/x",
        "ArtifactType": "filesystem",
        "Results": [
            {"Target": "package-lock.json"}
        ],
    }
    report = TrivyReport.model_validate(payload)
    assert report.SchemaVersion == 2
    assert report.ArtifactName == "/workspace/x"
    assert report.ArtifactType == "filesystem"
    assert len(report.Results) == 1
    result = report.Results[0]
    assert result.Target == "package-lock.json"
    assert result.Class is None
    assert result.Type is None
    assert result.Packages == []
    assert result.Vulnerabilities == []


def test_trivy_report_parses_full_fixture_and_iter_dependencies() -> None:
    """``iter_dependencies`` yields (ecosystem, package, target_path) for every package."""
    from libs.common.schemas.trivy import TrivyReport

    raw = (FIXTURE_DIR / "trivy_sample_report.json").read_text(encoding="utf-8")
    report = TrivyReport.model_validate_json(raw)

    assert report.ArtifactName == "/workspace/sample-project"
    assert len(report.Results) == 2

    deps = list(report.iter_dependencies())
    # 2 npm packages + 1 pipenv package = 3
    assert len(deps) == 3

    eco_name_target = [(eco, pkg.Name, target) for eco, pkg, target in deps]
    assert ("npm", "lodash", "package-lock.json") in eco_name_target
    assert ("npm", "express", "package-lock.json") in eco_name_target
    assert ("pipenv", "requests", "Pipfile.lock") in eco_name_target

    # Versions are present
    lodash = next(pkg for _, pkg, _ in deps if pkg.Name == "lodash")
    assert lodash.Version == "4.17.0"
    assert lodash.ID == "lodash@4.17.0"
    assert lodash.normalized_name == "lodash"


def test_trivy_report_iter_vulnerabilities_returns_cve_ids() -> None:
    """``iter_vulnerabilities`` correctly yields VulnerabilityID = CVE-..."""
    from libs.common.schemas.trivy import TrivyReport

    raw = (FIXTURE_DIR / "trivy_sample_report.json").read_text(encoding="utf-8")
    report = TrivyReport.model_validate_json(raw)

    vulns = list(report.iter_vulnerabilities())
    assert len(vulns) == 2

    by_id = {v.VulnerabilityID: (eco, v, tgt) for eco, v, tgt in vulns}
    assert "CVE-2019-10744" in by_id
    eco, vuln, target = by_id["CVE-2019-10744"]
    assert eco == "npm"
    assert target == "package-lock.json"
    assert vuln.PkgName == "lodash"
    assert vuln.InstalledVersion == "4.17.0"
    assert vuln.FixedVersion == "4.17.12"
    assert vuln.Severity == "CRITICAL"
    assert vuln.DataSource is not None
    assert vuln.DataSource["ID"] == "ghsa"
    assert vuln.PrimaryURL == "https://avd.aquasec.com/nvd/cve-2019-10744"
    # Fields not described explicitly (CVSS, CweIDs, ...) are preserved thanks to extra="allow"
    assert "CVSS" in vuln.model_extra
    assert vuln.model_extra["CVSS"]["nvd"]["V3Score"] == 9.8

    assert "CVE-2018-18074" in by_id
    eco2, _vuln2, target2 = by_id["CVE-2018-18074"]
    assert eco2 == "pipenv"
    assert target2 == "Pipfile.lock"


def test_trivy_report_allows_extra_top_level_fields() -> None:
    """Trivy adds new fields in every minor version — parsing must not fail."""
    from libs.common.schemas.trivy import TrivyReport

    payload = {
        "SchemaVersion": 2,
        "ArtifactName": "x",
        "Results": [],
        "CreatedAt": "2026-01-01T00:00:00Z",
        "future_field_2030": {"foo": "bar"},
    }
    report = TrivyReport.model_validate(payload)
    assert report.ArtifactName == "x"


# ---------------------------------------------------------------------------
# TrivyRunner — fixtures for mocking subprocess
# ---------------------------------------------------------------------------
def _make_proc(
    stdout: bytes = b"",
    stderr: bytes = b"",
    returncode: int = 0,
    communicate_delay: float | None = None,
) -> MagicMock:
    """A mocked ``asyncio.subprocess.Process`` object.

    - ``communicate`` — AsyncMock that returns ``(stdout, stderr)``;
    - ``returncode`` — attribute set after ``communicate``;
    - ``kill`` / ``wait`` — AsyncMocks (for the timeout path).
    """
    proc = MagicMock()
    proc.returncode = returncode

    if communicate_delay is None:
        proc.communicate = AsyncMock(return_value=(stdout, stderr))
    else:
        async def _slow_communicate() -> tuple[bytes, bytes]:
            await asyncio.sleep(communicate_delay)
            return (stdout, stderr)
        proc.communicate = AsyncMock(side_effect=_slow_communicate)

    proc.kill = MagicMock()
    proc.wait = AsyncMock(return_value=returncode)
    return proc


# ---------------------------------------------------------------------------
# scan_fs
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_scan_fs_parses_stdout_on_success() -> None:
    from libs.common.trivy.runner import TrivyRunner

    raw = (FIXTURE_DIR / "trivy_sample_report.json").read_text(encoding="utf-8")
    proc = _make_proc(stdout=raw.encode("utf-8"), returncode=0)

    with patch(
        "libs.common.trivy.runner.asyncio.create_subprocess_exec",
        new=AsyncMock(return_value=proc),
    ) as create_mock:
        runner = TrivyRunner(binary="trivy")
        report = await runner.scan_fs("/workspace/sample-project")

    assert report.ArtifactName == "/workspace/sample-project"
    assert len(report.Results) == 2

    # Command: trivy fs --format json --quiet <path>
    args, kwargs = create_mock.call_args
    assert args[0] == "trivy"
    assert "fs" in args
    assert "--format" in args
    fmt_idx = args.index("--format")
    assert args[fmt_idx + 1] == "json"
    assert "--quiet" in args
    assert args[-1] == "/workspace/sample-project"
    # offline / cache-dir are not passed by default
    assert "--cache-dir" not in args
    assert "--offline-scan" not in args


@pytest.mark.asyncio
async def test_scan_fs_accepts_pathlib_path() -> None:
    from libs.common.trivy.runner import TrivyRunner

    raw = (FIXTURE_DIR / "trivy_sample_report.json").read_text(encoding="utf-8")
    proc = _make_proc(stdout=raw.encode("utf-8"), returncode=0)

    with patch(
        "libs.common.trivy.runner.asyncio.create_subprocess_exec",
        new=AsyncMock(return_value=proc),
    ) as create_mock:
        runner = TrivyRunner()
        await runner.scan_fs(Path("/workspace/x"))

    args, _ = create_mock.call_args
    assert args[-1] == "/workspace/x"


@pytest.mark.asyncio
async def test_scan_fs_raises_trivy_error_on_nonzero_returncode() -> None:
    from libs.common.trivy.runner import TrivyError, TrivyRunner

    proc = _make_proc(
        stdout=b"",
        stderr=b"FATAL: failed to scan: db not found",
        returncode=1,
    )

    with patch(
        "libs.common.trivy.runner.asyncio.create_subprocess_exec",
        new=AsyncMock(return_value=proc),
    ):
        runner = TrivyRunner()
        with pytest.raises(TrivyError) as exc_info:
            await runner.scan_fs("/tmp/x")

    err = exc_info.value
    assert err.returncode == 1
    assert "db not found" in err.stderr


@pytest.mark.asyncio
async def test_scan_fs_raises_trivy_error_on_invalid_json() -> None:
    from libs.common.trivy.runner import TrivyError, TrivyRunner

    proc = _make_proc(stdout=b"this-is-not-json", returncode=0)

    with patch(
        "libs.common.trivy.runner.asyncio.create_subprocess_exec",
        new=AsyncMock(return_value=proc),
    ):
        runner = TrivyRunner()
        with pytest.raises(TrivyError) as exc_info:
            await runner.scan_fs("/tmp/x")

    assert exc_info.value.returncode == 0


@pytest.mark.asyncio
async def test_scan_fs_passes_cache_dir_argument() -> None:
    from libs.common.trivy.runner import TrivyRunner

    raw = '{"SchemaVersion": 2, "ArtifactName": "x", "Results": []}'
    proc = _make_proc(stdout=raw.encode("utf-8"), returncode=0)

    with patch(
        "libs.common.trivy.runner.asyncio.create_subprocess_exec",
        new=AsyncMock(return_value=proc),
    ) as create_mock:
        runner = TrivyRunner(cache_dir="/var/cache/trivy")
        await runner.scan_fs("/tmp/x")

    args, _ = create_mock.call_args
    assert "--cache-dir" in args
    idx = args.index("--cache-dir")
    assert args[idx + 1] == "/var/cache/trivy"


@pytest.mark.asyncio
async def test_scan_fs_passes_offline_scan_argument() -> None:
    from libs.common.trivy.runner import TrivyRunner

    raw = '{"SchemaVersion": 2, "ArtifactName": "x", "Results": []}'
    proc = _make_proc(stdout=raw.encode("utf-8"), returncode=0)

    with patch(
        "libs.common.trivy.runner.asyncio.create_subprocess_exec",
        new=AsyncMock(return_value=proc),
    ) as create_mock:
        runner = TrivyRunner(offline=True)
        await runner.scan_fs("/tmp/x")

    args, _ = create_mock.call_args
    assert "--offline-scan" in args


@pytest.mark.asyncio
async def test_scan_fs_timeout_raises_trivy_error_and_kills_process() -> None:
    """If the subprocess does not finish within the timeout — the runner kills it and raises TrivyError."""
    from libs.common.trivy.runner import TrivyError, TrivyRunner

    # communicate sleeps longer than the timeout
    proc = _make_proc(communicate_delay=1.0)

    with patch(
        "libs.common.trivy.runner.asyncio.create_subprocess_exec",
        new=AsyncMock(return_value=proc),
    ):
        runner = TrivyRunner(timeout=0.05)
        with pytest.raises(TrivyError) as exc_info:
            await runner.scan_fs("/tmp/x")

    msg = str(exc_info.value).lower()
    assert "timed out" in msg or "timeout" in msg
    # kill is called so we do not leave a hanging process
    proc.kill.assert_called_once()


# ---------------------------------------------------------------------------
# version
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_version_returns_trimmed_stdout() -> None:
    from libs.common.trivy.runner import TrivyRunner

    proc = _make_proc(stdout=b"Version: 0.57.0\n", returncode=0)

    with patch(
        "libs.common.trivy.runner.asyncio.create_subprocess_exec",
        new=AsyncMock(return_value=proc),
    ) as create_mock:
        runner = TrivyRunner()
        out = await runner.version()

    assert out == "Version: 0.57.0"
    args, _ = create_mock.call_args
    assert args[0] == "trivy"
    assert "--version" in args


@pytest.mark.asyncio
async def test_version_raises_on_nonzero_returncode() -> None:
    from libs.common.trivy.runner import TrivyError, TrivyRunner

    proc = _make_proc(stdout=b"", stderr=b"command not found", returncode=127)

    with patch(
        "libs.common.trivy.runner.asyncio.create_subprocess_exec",
        new=AsyncMock(return_value=proc),
    ):
        runner = TrivyRunner()
        with pytest.raises(TrivyError) as exc_info:
            await runner.version()

    assert exc_info.value.returncode == 127
