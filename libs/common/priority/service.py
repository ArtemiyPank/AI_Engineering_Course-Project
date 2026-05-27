"""Priority service: assemble :class:`PriorityContext` from the DB + UPSERT the result.

Architecture
============

The service is a thin orchestration layer between the DB and the
:class:`PriorityProvider`. It deliberately does not implement the ranking
logic itself: the algorithm lives in the providers (rule-based, Claude AI,
etc.), while the service only:

1. Assembles :class:`PriorityContext` from four tables
   (``vulnerabilities`` + ``cvss_scores`` + ``kev_flags`` + ``vulnerability_sources``
   limited to source='exploitdb').
2. Calls ``await provider.score(ctx)``.
3. Saves the :class:`PriorityResult` into ``priority_scores`` via
   ``ON CONFLICT (vuln_id, computed_by) DO UPDATE`` — this allows
   re-scoring the same vulnerability without accumulating duplicates.

The provider name for the PK ``priority_scores.computed_by`` is taken from
``provider.name`` — the registry guarantees name uniqueness.

Exploit and PoC detection
=========================

``exploit_count`` — the length of the ``exploits`` array in the payload of
the ``vulnerability_sources`` row with ``source='exploitdb'`` (this payload
is produced by :class:`ExploitDbSource` in the enrichment package). If no
such row exists — ``0``.

``has_public_poc`` is set to ``True`` if:

* ``exploit_count > 0`` (since there is an Exploit-DB entry — the PoC is
  certainly public);
* or ``vulnerability.raw['references']`` contains a URL with the marker
  ``"poc"`` or ``"exploit"`` (case-insensitive). This provides a signal
  even when Exploit-DB is empty — for example, for fresh CVEs.
"""
from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from libs.common.db.models import (
    CvssScore,
    KevFlag,
    PriorityScore,
    Vulnerability,
    VulnerabilitySource,
)
from libs.common.priority.base import (
    CvssData,
    KevData,
    PriorityContext,
    PriorityProvider,
    PriorityResult,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)


class PriorityVulnNotFoundError(LookupError):
    """vuln_id was not found in the DB — nothing to score."""


# Markers for the has_public_poc heuristic on OSV references.
_POC_MARKERS: tuple[str, ...] = ("poc", "exploit")


def _detect_poc_from_raw(raw: dict | None) -> bool:
    """Heuristic: is there a public-PoC signal in ``raw.references[*].url``.

    Safe against junk payloads: anything other than a list of dicts with a
    ``url`` field is ignored.
    """
    if not isinstance(raw, dict):
        return False
    refs = raw.get("references")
    if not isinstance(refs, list):
        return False
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        url = ref.get("url")
        if not isinstance(url, str):
            continue
        lowered = url.lower()
        if any(marker in lowered for marker in _POC_MARKERS):
            return True
    return False


def _count_exploits_in_payload(raw: dict | None) -> int:
    """Length of the ``exploits`` array in the exploitdb source payload.

    If the structure differs — return 0 (defensive strategy: the
    enrichment package may evolve).
    """
    if not isinstance(raw, dict):
        return 0
    exploits = raw.get("exploits")
    if isinstance(exploits, list):
        return len(exploits)
    return 0


async def build_context(session: AsyncSession, vuln_id: str) -> PriorityContext:
    """Assemble a :class:`PriorityContext` from the DB.

    Does 1 ``session.get`` + 3 ``execute`` queries (cvss_scores,
    kev_flag, vulnerability_sources with source='exploitdb'). This is a
    deliberate decision — separate simple queries are clearer and easier
    to mock in unit tests than a single big JOIN with post-processing.

    Raises:
        PriorityVulnNotFoundError: if ``vuln_id`` is not in the DB.
    """
    vuln = await session.get(Vulnerability, vuln_id)
    if vuln is None:
        raise PriorityVulnNotFoundError(f"Vulnerability '{vuln_id}' not found")

    cvss_rows = (
        await session.execute(
            select(CvssScore).where(CvssScore.vuln_id == vuln_id)
        )
    ).scalars().all()

    kev_row = (
        await session.execute(
            select(KevFlag).where(KevFlag.vuln_id == vuln_id)
        )
    ).scalar_one_or_none()

    exploitdb_row = (
        await session.execute(
            select(VulnerabilitySource).where(
                VulnerabilitySource.vuln_id == vuln_id,
                VulnerabilitySource.source == "exploitdb",
            )
        )
    ).scalar_one_or_none()

    cvss_data = [
        CvssData(
            version=row.version,
            base_score=row.base_score,
            base_severity=row.base_severity,
            vector=row.vector,
        )
        for row in cvss_rows
    ]

    kev_data: KevData | None = None
    if kev_row is not None:
        kev_data = KevData(
            date_added=kev_row.date_added,
            due_date=kev_row.due_date,
            ransomware_use=bool(kev_row.ransomware_use),
        )

    exploit_count = _count_exploits_in_payload(
        exploitdb_row.raw if exploitdb_row is not None else None
    )
    has_public_poc = exploit_count > 0 or _detect_poc_from_raw(vuln.raw)

    return PriorityContext(
        vuln_id=vuln.id,
        aliases=list(vuln.aliases or []),
        summary=vuln.summary,
        modified_at=vuln.modified_at,
        published_at=vuln.published_at,
        cvss_scores=cvss_data,
        kev=kev_data,
        exploit_count=exploit_count,
        has_public_poc=has_public_poc,
    )


async def score_vulnerability(
    session: AsyncSession,
    vuln_id: str,
    provider: PriorityProvider,
) -> PriorityResult:
    """Run ``vuln_id`` through ``provider`` and save the result.

    Steps:

    1. :func:`build_context` (raises :class:`PriorityVulnNotFoundError`
       if the vulnerability is not in the DB).
    2. ``await provider.score(ctx)``.
    3. UPSERT into ``priority_scores`` by PK ``(vuln_id, computed_by)``.

    Returns:
        :class:`PriorityResult` from the provider (whatever it returns,
        goes into the DB and is returned to the caller — convenient for
        logs and API).
    """
    ctx = await build_context(session, vuln_id)
    result = await provider.score(ctx)

    now = datetime.now(UTC)
    stmt = (
        pg_insert(PriorityScore)
        .values(
            vuln_id=vuln_id,
            computed_by=provider.name,
            score=result.score,
            factors=dict(result.factors),
            reasoning=result.reasoning,
            computed_at=now,
        )
        .on_conflict_do_update(
            index_elements=["vuln_id", "computed_by"],
            set_={
                "score": result.score,
                "factors": dict(result.factors),
                "reasoning": result.reasoning,
                "computed_at": now,
            },
        )
    )
    await session.execute(stmt)
    await session.commit()

    logger.info(
        "priority.scored",
        extra={
            "vuln_id": vuln_id,
            "provider": provider.name,
            "score": result.score,
        },
    )
    return result


__all__ = [
    "PriorityVulnNotFoundError",
    "build_context",
    "score_vulnerability",
]
