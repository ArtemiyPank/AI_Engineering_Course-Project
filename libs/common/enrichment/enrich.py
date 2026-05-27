"""Core logic for vulnerability enrichment.

The :func:`enrich_vulnerability` algorithm:

1. Load :class:`Vulnerability` (with aliases) by ``vuln_id``. Missing -> InvalidVulnIdError.
2. In parallel, call ``source.fetch(ctx)`` for all sources
   (``asyncio.gather(return_exceptions=True)``). A source can return:
   - :class:`SourceResult` -> ``sources_fetched += 1``;
   - ``None`` -> ``sources_skipped += 1``;
   - an exception -> ``sources_failed += 1`` (logged via ``logger.exception``).
3. For each successful :class:`SourceResult`:
   - upsert :class:`VulnerabilitySource` (PK ``vuln_id+source``);
   - if ``cvss`` is present — upsert :class:`CvssScore` for each version;
   - if ``kev`` is present — upsert :class:`KevFlag`.
4. Commit. Return :class:`EnrichmentStats`.

Upsert is implemented via ``postgresql.insert(...).on_conflict_do_update(...)``,
which provides idempotency: a repeated enrich of the same data does not produce
duplicates and refreshes ``fetched_at`` + the fields.

Compatibility with unit tests: a mock of ``session.execute`` is enough —
the specific SQL DSL does not matter for them.
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from libs.common.db.models import (
    CvssScore,
    KevFlag,
    Vulnerability,
    VulnerabilitySource,
)
from libs.common.enrichment.sources import (
    EnrichmentContext,
    EnrichmentSource,
    SourceResult,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)


class InvalidVulnIdError(LookupError):
    """vuln_id was not found in the DB — there is nothing to enrich."""


@dataclass(slots=True)
class EnrichmentStats:
    """Statistics of a :func:`enrich_vulnerability` run.

    Fields:
        sources_fetched: sources that successfully returned data.
        sources_skipped: sources that returned None (no suitable id /
            no data in the API).
        sources_failed: sources that raised an exception.
        cvss_records_written: total number of CvssScore upserts.
        kev_records_written: total number of KevFlag upserts (0 or 1).
    """

    sources_fetched: int = 0
    sources_skipped: int = 0
    sources_failed: int = 0
    cvss_records_written: int = 0
    kev_records_written: int = 0

    def as_dict(self) -> dict[str, int]:
        """Return the stats as a dict (for the arq job result)."""
        return {
            "sources_fetched": self.sources_fetched,
            "sources_skipped": self.sources_skipped,
            "sources_failed": self.sources_failed,
            "cvss_records_written": self.cvss_records_written,
            "kev_records_written": self.kev_records_written,
        }


async def enrich_vulnerability(
    session: AsyncSession,
    vuln_id: str,
    sources: list[EnrichmentSource],
) -> EnrichmentStats:
    """Enrich a single vulnerability by querying all ``sources``.

    Args:
        session: an open SQLAlchemy async session. The function does one
            ``commit`` at the end (for all upserts together).
        vuln_id: vulnerability identifier (e.g. ``"CVE-2021-44228"``
            or ``"GHSA-jfh8-c2jp-5v3q"``).
        sources: list of sources; already registered (e.g. via
            :func:`register_default_sources`).

    Returns:
        :class:`EnrichmentStats` with a breakdown of the run.

    Raises:
        InvalidVulnIdError: if there is no vulnerability with this ``vuln_id`` in the DB.
    """
    vuln = await session.get(Vulnerability, vuln_id)
    if vuln is None:
        raise InvalidVulnIdError(f"Vulnerability '{vuln_id}' not found")

    ctx = EnrichmentContext(vuln_id=vuln_id, aliases=list(vuln.aliases or []))

    # Parallel fetch with error collection (one broken source does not break the rest).
    results = await asyncio.gather(
        *(s.fetch(ctx) for s in sources),
        return_exceptions=True,
    )

    stats = EnrichmentStats()
    now = datetime.now(UTC)

    for source, result in zip(sources, results, strict=True):
        if isinstance(result, BaseException):
            stats.sources_failed += 1
            logger.exception(
                "enrichment: source=%s failed for vuln_id=%s",
                source.name,
                vuln_id,
                exc_info=result,
            )
            continue
        if result is None:
            stats.sources_skipped += 1
            continue

        stats.sources_fetched += 1
        await _persist_source_result(session, vuln_id, result, now, stats)

    await session.commit()
    return stats


async def _persist_source_result(
    session: AsyncSession,
    vuln_id: str,
    result: SourceResult,
    now: datetime,
    stats: EnrichmentStats,
) -> None:
    """Upsert a single :class:`SourceResult` into the DB (without commit).

    Uses the PG-specific ``ON CONFLICT DO UPDATE``. With the SQLAlchemy
    mocks in unit tests this reduces to a single ``session.execute(stmt)``
    per upsert — the SQL details are opaque to them.
    """
    # 1) vulnerability_sources.
    src_stmt = (
        pg_insert(VulnerabilitySource)
        .values(
            vuln_id=vuln_id,
            source=result.source,
            raw=result.raw,
            fetched_at=now,
        )
        .on_conflict_do_update(
            index_elements=["vuln_id", "source"],
            set_={"raw": result.raw, "fetched_at": now},
        )
    )
    await session.execute(src_stmt)

    # 2) cvss_scores — a separate upsert per version.
    if result.cvss:
        for c in result.cvss:
            cvss_stmt = (
                pg_insert(CvssScore)
                .values(
                    vuln_id=vuln_id,
                    version=c.version,
                    vector=c.vector,
                    base_score=c.base_score,
                    base_severity=c.base_severity,
                    exploitability_score=c.exploitability_score,
                    impact_score=c.impact_score,
                    source=c.source,
                    fetched_at=now,
                )
                .on_conflict_do_update(
                    index_elements=["vuln_id", "version"],
                    set_={
                        "vector": c.vector,
                        "base_score": c.base_score,
                        "base_severity": c.base_severity,
                        "exploitability_score": c.exploitability_score,
                        "impact_score": c.impact_score,
                        "source": c.source,
                        "fetched_at": now,
                    },
                )
            )
            await session.execute(cvss_stmt)
            stats.cvss_records_written += 1

    # 3) kev_flags — 1:1 to vuln_id.
    if result.kev is not None:
        kev = result.kev
        kev_stmt = (
            pg_insert(KevFlag)
            .values(
                vuln_id=vuln_id,
                date_added=kev.date_added,
                due_date=kev.due_date,
                vendor_project=kev.vendor_project,
                product=kev.product,
                vulnerability_name=kev.vulnerability_name,
                ransomware_use=kev.ransomware_use,
                notes=kev.notes,
                fetched_at=now,
            )
            .on_conflict_do_update(
                index_elements=["vuln_id"],
                set_={
                    "date_added": kev.date_added,
                    "due_date": kev.due_date,
                    "vendor_project": kev.vendor_project,
                    "product": kev.product,
                    "vulnerability_name": kev.vulnerability_name,
                    "ransomware_use": kev.ransomware_use,
                    "notes": kev.notes,
                    "fetched_at": now,
                },
            )
        )
        await session.execute(kev_stmt)
        stats.kev_records_written += 1


# Re-export select for downstream consumers (oss tests sometimes reach for it).
__all__ = [
    "EnrichmentStats",
    "InvalidVulnIdError",
    "enrich_vulnerability",
    "select",  # convenience: imported together with the enrich function
]
