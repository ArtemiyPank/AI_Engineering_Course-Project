"""Enrichment package: business logic for enriching vulnerabilities from external sources.

Main entities:

* :class:`EnrichmentSource` — source Protocol (NVD/GHSA/KEV/Exploit-DB).
* :class:`SourceResult` — normalized fetch result from a single source.
* :class:`SourceClients` — bundle of clients for :func:`register_default_sources`.
* :func:`register_default_sources` — build the standard set of sources.
* :func:`enrich_vulnerability` — orchestrator: vuln_id -> fetch all -> upsert.
* :class:`EnrichmentStats` — statistics of a run.
* :class:`InvalidVulnIdError` — vuln_id was not found in the DB.
"""
from __future__ import annotations

from libs.common.enrichment.enrich import (
    EnrichmentStats,
    InvalidVulnIdError,
    enrich_vulnerability,
)
from libs.common.enrichment.sources import (
    CvssData,
    EnrichmentContext,
    EnrichmentSource,
    ExploitData,
    ExploitDbSource,
    GhsaSource,
    KevData,
    KevSource,
    NvdSource,
    SourceClients,
    SourceResult,
    register_default_sources,
)

__all__ = [
    "CvssData",
    "EnrichmentContext",
    "EnrichmentSource",
    "EnrichmentStats",
    "ExploitData",
    "ExploitDbSource",
    "GhsaSource",
    "InvalidVulnIdError",
    "KevData",
    "KevSource",
    "NvdSource",
    "SourceClients",
    "SourceResult",
    "enrich_vulnerability",
    "register_default_sources",
]
