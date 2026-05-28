"""Pydantic schemas for the JSON output of ``trivy fs --format json`` (Trivy v0.50+).

Fields are named in PascalCase, as in the real Trivy JSON: this simplifies
diffing during debugging and helps catch typos in keys precisely. All
models allow ``extra="allow"`` — Trivy adds new sections in every minor
release (Identifier, Layer, PkgIdentifier, Status, ...), and the schemas
must not break on a CLI upgrade.

This module describes only the fields actually needed by the Vulnerability
Analyzer platform (package identification + basic vulnerability info).
Everything else is reachable through ``model_extra``.

See also :mod:`libs.common.trivy.runner`, which invokes the CLI and parses
stdout as :class:`TrivyReport`.
"""
from __future__ import annotations

from collections.abc import Iterator

from pydantic import BaseModel, ConfigDict


class TrivyPackage(BaseModel):
    """Description of a single package found by Trivy in a lock file / manifest."""

    model_config = ConfigDict(extra="allow")

    Name: str
    Version: str = ""
    ID: str | None = None

    @property
    def normalized_name(self) -> str:
        """Lower-cased name — for matching against OSV/GHSA (ecosystem-aware lookup)."""
        return self.Name.lower()


class TrivyVulnerability(BaseModel):
    """A single Trivy vulnerability.

    ``VulnerabilityID`` is typically ``CVE-...``, but for package advisories
    it can be ``GHSA-...`` (Trivy pulls GHSA as the primary source for
    npm/PyPI/...) — both formats are valid.
    """

    model_config = ConfigDict(extra="allow")

    VulnerabilityID: str
    PkgName: str
    InstalledVersion: str = ""
    FixedVersion: str | None = None
    Severity: str | None = None
    Title: str | None = None
    Description: str | None = None
    References: list[str] = []
    PrimaryURL: str | None = None
    DataSource: dict | None = None


class TrivyResult(BaseModel):
    """A single Results block: corresponds to one lock file / target."""

    model_config = ConfigDict(extra="allow")

    Target: str
    Class: str | None = None
    Type: str | None = None
    Packages: list[TrivyPackage] = []
    Vulnerabilities: list[TrivyVulnerability] = []


class TrivyReport(BaseModel):
    """The root schema of the Trivy JSON report (`trivy fs --format json`).

    ``ArtifactName`` — the path we passed to ``trivy fs``.
    ``ArtifactType`` — for ``fs`` this is always ``"filesystem"``, but
    we keep it as ``Optional[str]`` so as not to fail on possible schema
    changes.
    """

    model_config = ConfigDict(extra="allow")

    SchemaVersion: int = 2
    ArtifactName: str
    ArtifactType: str | None = None
    Results: list[TrivyResult] = []

    def iter_dependencies(
        self,
    ) -> Iterator[tuple[str, TrivyPackage, str]]:
        """Yield ``(ecosystem, package, target_path)`` for all packages.

        ``ecosystem`` is taken from ``Result.Type`` (``npm``, ``pip``,
        ``gomod``, etc.); if it is not specified — return ``"unknown"``.
        """
        for result in self.Results:
            ecosystem = result.Type or "unknown"
            for pkg in result.Packages:
                yield (ecosystem, pkg, result.Target)

    def iter_vulnerabilities(
        self,
    ) -> Iterator[tuple[str, TrivyVulnerability, str]]:
        """Yield ``(ecosystem, vulnerability, target_path)``.

        Convenient for the enrichment pipeline: each vulnerability is
        already bound to an ecosystem and a lock file.
        """
        for result in self.Results:
            ecosystem = result.Type or "unknown"
            for vuln in result.Vulnerabilities:
                yield (ecosystem, vuln, result.Target)
