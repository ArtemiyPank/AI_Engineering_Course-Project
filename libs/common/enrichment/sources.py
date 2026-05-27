"""Registry of enrichment sources.

Each source is a thin adapter on top of the corresponding HTTP client
(:class:`NVDClient`, :class:`GHSAClient`, :class:`KEVClient`,
:class:`ExploitDBClient`). All sources implement the single Protocol
:class:`EnrichmentSource` with a :meth:`fetch` method, which allows
:func:`enrich_vulnerability` to walk over them uniformly and in parallel.

Design decisions:

* **Protocol instead of ABC**. Sources can live in different packages and
  do not need to inherit from a common class — this makes adding new
  sources easier (in the future — exploit feeds, vendor advisories).
* **SourceResult — single format**. The source normalizes its client's
  response into (raw, cvss?, kev?, exploits?). The core logic (enrich.py)
  works only with :class:`SourceResult` — no knowledge of clients.
* **Identifier choice — inside the source**. Each source decides on its
  own which id from ``vuln_id + aliases`` is suitable:
  - NVD/KEV/ExploitDB only understand ``CVE-...``;
  - GHSA understands ``GHSA-...``;
  If a suitable id is not present — the source returns ``None`` (skipped).
* **register_default_sources**. Bundle factory for worker startup.
  ``GhsaSource`` is optional: if ``GHSAClient`` is not provided (no
  GITHUB_TOKEN), it simply does not end up in the list.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from libs.common.clients.exploitdb import ExploitDBClient
    from libs.common.clients.ghsa import GHSAClient
    from libs.common.clients.kev import KEVClient
    from libs.common.clients.nvd import NVDClient

logger = logging.getLogger(__name__)

_CVE_RE = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)
_GHSA_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Normalized dataclass results.
# ---------------------------------------------------------------------------
@dataclass(slots=True, frozen=True)
class CvssData:
    """One CVSS score, ready to be written into :class:`CvssScore`.

    ``version``+``vuln_id`` form the composite PK, so the source must
    set them correctly.
    """

    version: str
    vector: str
    base_score: float
    base_severity: str | None = None
    exploitability_score: float | None = None
    impact_score: float | None = None
    source: str = "unknown"


@dataclass(slots=True, frozen=True)
class KevData:
    """KEV flag, ready to be written into :class:`KevFlag` (1:1 to vuln_id)."""

    date_added: object  # datetime.date — kept as ``object`` for slot-frozen.
    due_date: object | None = None
    vendor_project: str | None = None
    product: str | None = None
    vulnerability_name: str | None = None
    ransomware_use: bool = False
    notes: str | None = None


@dataclass(slots=True, frozen=True)
class ExploitData:
    """An exploit record.

    Right now exploits do not have a dedicated table — they are stored in
    ``VulnerabilitySource.raw`` as part of the ``exploitdb`` payload.
    The structure is reserved: when an exploits table is added, the data
    will be promoted here through enrichment-core.
    """

    edb_id: int
    description: str
    source_url: str | None = None
    date_published: str | None = None
    verified: bool = False


@dataclass(slots=True)
class SourceResult:
    """Normalized fetch result from a single source.

    ``raw`` is always set (it is the source's raw payload, goes into
    ``vulnerability_sources``). The other fields are optional normalizations.
    """

    source: str
    raw: dict
    cvss: list[CvssData] | None = None
    kev: KevData | None = None
    exploits: list[ExploitData] | None = None


# ---------------------------------------------------------------------------
# Context and source protocol.
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class EnrichmentContext:
    """Context of a single enrichment pass for one vuln_id.

    Contains enough information for the source to choose itself with which
    identifier to query its API. ``aliases`` is a copy of
    ``Vulnerability.aliases``.
    """

    vuln_id: str
    aliases: list[str] = field(default_factory=list)

    @property
    def all_ids(self) -> list[str]:
        """vuln_id + aliases, in this order. We do not dedupe (there should be no duplicates)."""
        return [self.vuln_id, *self.aliases]

    def first_cve(self) -> str | None:
        """First CVE-id in vuln_id or aliases; ``None`` if there is none."""
        for ident in self.all_ids:
            if _CVE_RE.match(ident):
                return ident.upper()
        return None

    def first_ghsa(self) -> str | None:
        """First GHSA-id in vuln_id or aliases; ``None`` if there is none."""
        for ident in self.all_ids:
            if _GHSA_RE.match(ident):
                return ident
        return None


@runtime_checkable
class EnrichmentSource(Protocol):
    """Protocol of an enrichment source.

    Implementation:
    - returns ``SourceResult`` on a successful fetch;
    - returns ``None`` if there is no data (no suitable id, or the
      external API responded "not found");
    - may raise an exception — core will catch it (gather with
      ``return_exceptions=True``) and count it as ``sources_failed``.
    """

    name: str

    async def fetch(self, ctx: EnrichmentContext) -> SourceResult | None:
        ...


# ---------------------------------------------------------------------------
# Concrete sources.
# ---------------------------------------------------------------------------
class NvdSource:
    """NVD CVE API 2.0. Works only with CVE-id."""

    name = "nvd"

    def __init__(self, client: NVDClient) -> None:
        self._client = client

    async def fetch(self, ctx: EnrichmentContext) -> SourceResult | None:
        cve_id = ctx.first_cve()
        if cve_id is None:
            return None

        item = await self._client.get_cve(cve_id)
        if item is None:
            return None

        # CVSS: gather all available metrics from the NVD payload (V4.0/V3.1/V3.0/V2).
        cvss: list[CvssData] = []
        metrics = item.metrics
        for src_list in (
            metrics.cvssMetricV40,
            metrics.cvssMetricV31,
            metrics.cvssMetricV30,
            metrics.cvssMetricV2,
        ):
            if not src_list:
                continue
            # Take the first (Primary) for each version — this is the typical NVD pattern.
            metric = src_list[0]
            data = metric.cvssData
            cvss.append(
                CvssData(
                    version=data.version,
                    vector=data.vectorString,
                    base_score=data.baseScore,
                    base_severity=data.baseSeverity,
                    exploitability_score=data.exploitabilityScore,
                    impact_score=data.impactScore,
                    source="nvd",
                )
            )

        return SourceResult(
            source=self.name,
            raw=item.model_dump(mode="json"),
            cvss=cvss or None,
        )


class GhsaSource:
    """GitHub Security Advisories. Works with GHSA-id.

    If the vuln has no GHSA-id either in id or in aliases — returns ``None``.
    """

    name = "ghsa"

    def __init__(self, client: GHSAClient) -> None:
        self._client = client

    async def fetch(self, ctx: EnrichmentContext) -> SourceResult | None:
        ghsa_id = ctx.first_ghsa()
        if ghsa_id is None:
            return None

        advisory = await self._client.get_advisory(ghsa_id)
        if advisory is None:
            return None

        cvss: list[CvssData] | None = None
        if advisory.cvss is not None and advisory.cvss.vectorString:
            # GHSA does not publish ``version`` separately — extract it from vectorString
            # (``CVSS:3.1/...`` or ``CVSS:4.0/...``); fallback "3.1".
            version = _infer_cvss_version(advisory.cvss.vectorString) or "3.1"
            cvss = [
                CvssData(
                    version=version,
                    vector=advisory.cvss.vectorString,
                    base_score=advisory.cvss.score or 0.0,
                    base_severity=advisory.severity,
                    source="ghsa",
                )
            ]

        return SourceResult(
            source=self.name,
            raw=advisory.model_dump(mode="json"),
            cvss=cvss,
        )


class KevSource:
    """CISA KEV. CVE-id only (KEV is indexed only by CVE)."""

    name = "kev"

    def __init__(self, client: KEVClient) -> None:
        self._client = client

    async def fetch(self, ctx: EnrichmentContext) -> SourceResult | None:
        cve_id = ctx.first_cve()
        if cve_id is None:
            return None

        entry = await self._client.lookup(cve_id)
        if entry is None:
            return None

        kev = KevData(
            date_added=entry.dateAdded,
            due_date=entry.dueDate,
            vendor_project=entry.vendorProject,
            product=entry.product,
            vulnerability_name=entry.vulnerabilityName,
            ransomware_use=entry.is_ransomware_use,
            notes=entry.notes,
        )
        return SourceResult(
            source=self.name,
            raw=entry.model_dump(mode="json"),
            kev=kev,
        )


class ExploitDbSource:
    """Exploit-DB. CVE-id only; lookup returns a list of exploits."""

    name = "exploitdb"

    def __init__(self, client: ExploitDBClient) -> None:
        self._client = client

    async def fetch(self, ctx: EnrichmentContext) -> SourceResult | None:
        cve_id = ctx.first_cve()
        if cve_id is None:
            return None

        entries = await self._client.lookup(cve_id)
        if not entries:
            return None

        exploits = [
            ExploitData(
                edb_id=e.id,
                description=e.description,
                source_url=e.source_url,
                date_published=(
                    e.date_published.isoformat() if e.date_published else None
                ),
                verified=e.verified,
            )
            for e in entries
        ]

        return SourceResult(
            source=self.name,
            raw={"exploits": [e.model_dump(mode="json") for e in entries]},
            exploits=exploits,
        )


# ---------------------------------------------------------------------------
# Client bundle + registry factory.
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class SourceClients:
    """Optional clients for the source factory.

    ``ghsa`` — ``None`` if the configuration has no ``GITHUB_TOKEN``: in
    that case GhsaSource is simply not registered.
    """

    nvd: NVDClient | None = None
    ghsa: GHSAClient | None = None
    kev: KEVClient | None = None
    exploitdb: ExploitDBClient | None = None


def register_default_sources(clients: SourceClients) -> list[EnrichmentSource]:
    """Build the standard set of sources from the available clients.

    If a specific client is not provided — the corresponding source is
    excluded. For GHSA a warning is additionally logged: this is a
    typical case (no GITHUB_TOKEN) that is useful to see in logs.
    """
    sources: list[EnrichmentSource] = []
    if clients.nvd is not None:
        sources.append(NvdSource(clients.nvd))
    if clients.ghsa is not None:
        sources.append(GhsaSource(clients.ghsa))
    else:
        logger.warning(
            "enrichment: GHSA source disabled (no GHSAClient supplied — "
            "GITHUB_TOKEN missing?)"
        )
    if clients.kev is not None:
        sources.append(KevSource(clients.kev))
    if clients.exploitdb is not None:
        sources.append(ExploitDbSource(clients.exploitdb))
    return sources


# ---------------------------------------------------------------------------
# Utilities.
# ---------------------------------------------------------------------------
_CVSS_VERSION_RE = re.compile(r"^CVSS:(\d+\.\d+)/")


def _infer_cvss_version(vector: str) -> str | None:
    """Extract the version from ``CVSS:X.Y/...`` or return ``None``."""
    if not vector:
        return None
    m = _CVSS_VERSION_RE.match(vector)
    return m.group(1) if m else None


__all__ = [
    "CvssData",
    "EnrichmentContext",
    "EnrichmentSource",
    "ExploitData",
    "ExploitDbSource",
    "GhsaSource",
    "KevData",
    "KevSource",
    "NvdSource",
    "SourceClients",
    "SourceResult",
    "register_default_sources",
]
