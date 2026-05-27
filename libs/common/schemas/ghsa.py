"""Pydantic schemas for GitHub Security Advisories (GHSA).

The structure matches the GitHub GraphQL API response
(the ``SecurityAdvisory`` type: https://docs.github.com/en/graphql/reference/objects#securityadvisory).

GraphQL wraps lists in connection objects with a ``nodes`` field
(for example, ``cwes.nodes``, ``vulnerabilities.nodes``). To work with
lists directly in code, :class:`GhsaAdvisory` has the
:meth:`GhsaAdvisory.from_graphql` method which unwraps ``.nodes`` into
flat fields ``cwes_nodes`` / ``vulnerabilities_nodes``.

The GitHub API is evolving — :class:`GhsaAdvisory` uses ``extra="allow"``
so parsing does not break on new fields.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class GhsaCvss(BaseModel):
    """The ``cvss`` block inside a SecurityAdvisory.

    GitHub returns a numeric score and a vector string. Both fields are
    optional: older advisories may lack CVSS.
    """

    score: float | None = None
    vectorString: str | None = None


class GhsaCwe(BaseModel):
    """A CWE record: id + (optionally) human-readable name and description."""

    cweId: str
    name: str | None = None
    description: str | None = None


class GhsaIdentifier(BaseModel):
    """Advisory identifier: ``type`` ('CVE' | 'GHSA') + ``value``."""

    type: str
    value: str


class GhsaReference(BaseModel):
    """A link from the references section (URL to NVD, to a git commit, etc.)."""

    url: str


class GhsaPackage(BaseModel):
    """Package: ecosystem (MAVEN/NPM/PIP/...) + name."""

    ecosystem: str
    name: str


class GhsaVulnerableRange(BaseModel):
    """Range of vulnerable versions inside SecurityAdvisory.vulnerabilities.

    ``firstPatchedVersion`` is kept as a ``dict``: the GraphQL schema is
    an object ``{identifier: String}``, but the field sometimes comes as
    ``null``. Storing as a dict is the most convenient for DB serialization.
    """

    package: GhsaPackage
    vulnerableVersionRange: str | None = None
    firstPatchedVersion: dict[str, Any] | None = None


class GhsaAdvisory(BaseModel):
    """The main schema — a single GHSA advisory.

    Field names match the GraphQL response (camelCase) — this simplifies
    debugging and comparison with docs.github.com.
    """

    model_config = ConfigDict(extra="allow")

    ghsaId: str
    summary: str | None = None
    description: str | None = None
    severity: str | None = None
    publishedAt: datetime | None = None
    updatedAt: datetime | None = None
    withdrawnAt: datetime | None = None
    cvss: GhsaCvss | None = None
    cwes_nodes: list[GhsaCwe] = []
    identifiers: list[GhsaIdentifier] = []
    references: list[GhsaReference] = []
    vulnerabilities_nodes: list[GhsaVulnerableRange] = []

    @property
    def cve_id(self) -> str | None:
        """The advisory's CVE identifier or ``None`` if no CVE is assigned.

        Returns the value of the first ``identifier.value`` whose
        ``type == 'CVE'``. Not all GHSAs have a CVE (there are private
        advisories and records in the early disclosure stage).
        """
        for ident in self.identifiers:
            if ident.type == "CVE":
                return ident.value
        return None

    @classmethod
    def from_graphql(cls, raw: dict[str, Any]) -> GhsaAdvisory:
        """Build a :class:`GhsaAdvisory` from the GraphQL response.

        Unwraps connection fields (``cwes.nodes``, ``vulnerabilities.nodes``)
        into flat lists. On missing/``null`` blocks — an empty list.
        """
        # Make a copy to avoid mutating the input.
        data = dict(raw)

        cwes_block = data.pop("cwes", None) or {}
        data["cwes_nodes"] = cwes_block.get("nodes") or []

        vulns_block = data.pop("vulnerabilities", None) or {}
        data["vulnerabilities_nodes"] = vulns_block.get("nodes") or []

        return cls.model_validate(data)
