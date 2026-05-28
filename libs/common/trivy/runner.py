"""Asynchronous wrapper around the Trivy CLI.

Runs ``trivy fs --format json --quiet ...`` in a child process, reads
stdout/stderr in full, parses the JSON into :class:`TrivyReport`.

Principles:

- ``asyncio.create_subprocess_exec`` (no shell=True) — no parsing of
  user-supplied strings through the shell;
- timeout — via :func:`asyncio.wait_for`; if the process did not finish,
  we send ``kill()`` and raise :class:`TrivyError`;
- any non-zero returncode or invalid JSON -> :class:`TrivyError` with the
  original stderr and returncode, so the calling code can log them.

See the corresponding schemas in :mod:`libs.common.schemas.trivy`.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path

from pydantic import ValidationError

from libs.common.schemas.trivy import TrivyReport


class TrivyError(RuntimeError):
    """Any error of running / parsing Trivy.

    Attributes:

    - ``returncode``: process exit code (``None`` if the process did not start);
    - ``stderr``: contents of stderr (if any) — for logging and tracing.
    """

    def __init__(
        self,
        message: str,
        returncode: int | None = None,
        stderr: str = "",
    ) -> None:
        super().__init__(message)
        self.returncode = returncode
        self.stderr = stderr


class TrivyRunner:
    """Async wrapper around the Trivy CLI.

    Parameters:

    - ``binary``: path / name of the binary (default ``"trivy"``);
    - ``cache_dir``: if provided — passed to the CLI as ``--cache-dir``.
      If ``None``, Trivy reads ``TRIVY_CACHE_DIR`` from env on its own;
    - ``timeout``: hard cap per scan (sec). On expiry the process is
      killed and :class:`TrivyError` is raised;
    - ``offline``: add ``--offline-scan`` (do not go online for
      advisory updates — the DB is already synchronized separately).
    """

    def __init__(
        self,
        binary: str = "trivy",
        cache_dir: str | None = None,
        timeout: float = 300.0,
        offline: bool = False,
    ) -> None:
        self._binary = binary
        self._cache_dir = cache_dir
        self._timeout = timeout
        self._offline = offline

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    async def scan_fs(self, path: str | Path) -> TrivyReport:
        """Run ``trivy fs --format json --quiet <path>`` and parse the output.

        Optional flags (``--cache-dir``, ``--offline-scan``) are added per
        the constructor.

        Raises:
            TrivyError: if the process exited with a non-zero code, timed
                out, or produced invalid JSON.
        """
        argv: list[str] = [self._binary, "fs", "--format", "json", "--quiet"]
        if self._cache_dir is not None:
            argv.extend(["--cache-dir", self._cache_dir])
        if self._offline:
            argv.append("--offline-scan")
        argv.append(str(path))

        stdout, stderr, returncode = await self._run(argv)

        if returncode != 0:
            raise TrivyError(
                f"trivy exited with non-zero code {returncode}",
                returncode=returncode,
                stderr=stderr.decode("utf-8", errors="replace"),
            )

        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise TrivyError(
                f"failed to parse trivy JSON output: {exc}",
                returncode=returncode,
                stderr=stderr.decode("utf-8", errors="replace"),
            ) from exc

        try:
            return TrivyReport.model_validate(payload)
        except ValidationError as exc:
            raise TrivyError(
                f"trivy JSON does not match expected schema: {exc}",
                returncode=returncode,
                stderr=stderr.decode("utf-8", errors="replace"),
            ) from exc

    async def version(self) -> str:
        """Return the string from ``trivy --version`` (in full, with trailing
        newlines trimmed by ``.strip()``).
        """
        argv = [self._binary, "--version"]
        stdout, stderr, returncode = await self._run(argv)
        if returncode != 0:
            raise TrivyError(
                f"trivy --version exited with code {returncode}",
                returncode=returncode,
                stderr=stderr.decode("utf-8", errors="replace"),
            )
        return stdout.decode("utf-8", errors="replace").strip()

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------
    async def _run(self, argv: list[str]) -> tuple[bytes, bytes, int | None]:
        """Run the process, wait for completion respecting ``self._timeout``.

        Returns ``(stdout, stderr, returncode)``. On timeout — kill and
        :class:`TrivyError`.
        """
        try:
            process = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise TrivyError(
                f"trivy binary not found: {argv[0]!r}",
                returncode=None,
                stderr=str(exc),
            ) from exc

        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=self._timeout,
            )
        except TimeoutError as exc:
            # Make sure we do not leave the process hanging.
            # ProcessLookupError — the process already exited between check and kill.
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            # wait for completion after kill, but do not block the test indefinitely
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(process.wait(), timeout=5.0)
            raise TrivyError(
                f"trivy timed out after {self._timeout}s",
                returncode=process.returncode,
                stderr="",
            ) from exc

        return stdout, stderr, process.returncode
