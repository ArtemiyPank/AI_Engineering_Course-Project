"""Pydantic schemas for the OSV format (https://ossf.github.io/osv-schema/).

The minimum required set of fields for the Vulnerability Analyzer platform:
- identification (id, aliases, related)
- metadata (summary, details, published, modified, withdrawn)
- severity (CVSS vectors, GHSA levels)
- affected (packages + version ranges)
- references (links to advisories)

The OSV format is evolving: new fields appear regularly (cwe_ids,
credits, attribution, etc.). To keep parsing from breaking on recent
records, :class:`OsvVulnerability` uses ``extra="allow"``.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class OsvSeverity(BaseModel):
    """The severity block inside an OSV record.

    ``type`` — an enum-like string: ``CVSS_V2``, ``CVSS_V3``, ``CVSS_V4``,
    more rarely specific formats (``GHSA``, etc.). For CVSS, ``score`` is
    a vector string (e.g. ``CVSS:3.1/AV:N/...``).
    """

    type: str
    score: str


class OsvAffectedPackage(BaseModel):
    """Identification of an affected package: ecosystem + name (+ optional purl)."""

    ecosystem: str
    name: str
    purl: str | None = None


class OsvRange(BaseModel):
    """A range of vulnerable versions.

    ``type`` — ``ECOSYSTEM`` | ``SEMVER`` | ``GIT``.
    ``events`` — a list of dicts like ``{"introduced": "0"}`` /
    ``{"fixed": "1.2.3"}``; the structure depends on the range type, so
    we keep it as ``list[dict]``.
    """

    type: str
    events: list[dict[str, Any]]


class OsvAffected(BaseModel):
    """Affected package + ranges/versions + database_specific."""

    package: OsvAffectedPackage
    ranges: list[OsvRange] = []
    versions: list[str] = []
    database_specific: dict[str, Any] | None = None


class OsvReference(BaseModel):
    """A link from the references section (ADVISORY, FIX, WEB, REPORT, ...)."""

    type: str
    url: str


class OsvVulnerability(BaseModel):
    """The main schema — a single OSV record.

    Matches OSV schema v1.6+ (https://ossf.github.io/osv-schema/).
    Fields not critical for the platform are kept in ``model_extra``
    thanks to ``extra="allow"`` — this gives resilience against new
    fields appearing in the standard.
    """

    model_config = ConfigDict(extra="allow")

    schema_version: str = "1.6.0"
    id: str
    aliases: list[str] = []
    related: list[str] = []
    summary: str | None = None
    details: str | None = None
    severity: list[OsvSeverity] = []
    published: datetime | None = None
    modified: datetime
    withdrawn: datetime | None = None
    affected: list[OsvAffected] = []
    references: list[OsvReference] = []
    database_specific: dict[str, Any] | None = None

    @property
    def primary_cvss(self) -> str | None:
        """The first CVSS vector from severity, or ``None``.

        Ignores non-CVSS blocks (for example, a ``GHSA`` level). If the
        record has multiple CVSS blocks (V3 + V4) — the one that came
        first is returned.
        """
        for sev in self.severity:
            if "CVSS" in sev.type.upper():
                return sev.score
        return None
