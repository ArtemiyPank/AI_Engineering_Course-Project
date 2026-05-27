"""Incremental synchronization of OSV data into the DB.

The :func:`sync_ecosystem` algorithm for each OSV record ``v``:

1. ``canonical = canonical_json(v.model_dump(mode='json'))`` — canonicalized JSON.
2. ``content_hash = sha256(canonical)`` — hash of the current payload.
3. If there is no row with id=v.id in the DB -> INSERT + history-row with this snapshot.
4. If there is one and ``content_hash`` differs from the latest history -> UPDATE + history-row.
5. If there is one and the hash matches -> only ``last_seen_at = now()``.
6. After the pass — Redis is updated with the key
   ``osv:checkpoint:<ecosystem>`` set to ``max(v.modified)`` (ISO-8601).

Design:

* For each record we do a separate ``commit`` — this gives resilience against
  individual errors (one corrupted record does not blow up the whole batch) and
  records progress. Stat counters (``new``/``updated``/``unchanged``/``errors``)
  reflect the per-record result.
* ``ON CONFLICT`` is intentionally not used: we already read the row via
  ``session.get(id)`` to decide which of the 3 branches (insert/update/touch)
  to take, and need to compare ``content_hash`` against the latest history snapshot.
  PG upsert would not have given us this branching logic for free.
"""
from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from libs.common.db.models import Vulnerability, VulnerabilityHistory
from libs.common.schemas.osv import OsvVulnerability

if TYPE_CHECKING:
    from arq.connections import ArqRedis
    from redis.asyncio import Redis

    from libs.common.clients.osv import OSVClient

logger = logging.getLogger(__name__)

CHECKPOINT_KEY_TEMPLATE = "osv:checkpoint:{ecosystem}"


@dataclass(slots=True)
class SyncStats:
    """Statistics of a :func:`sync_ecosystem` run.

    Fields:
        new: number of inserted vulnerabilities.
        updated: number of updated (content_hash changed).
        unchanged: number of "touches" without changes (only last_seen_at).
        errors: number of parsing/insert errors (non-critical — sync continues).
    """

    new: int = 0
    updated: int = 0
    unchanged: int = 0
    errors: int = 0

    def as_dict(self) -> dict[str, int]:
        """Return the stats as a dict (for the arq job result)."""
        return {
            "new": self.new,
            "updated": self.updated,
            "unchanged": self.unchanged,
            "errors": self.errors,
        }


def compute_content_hash(payload: dict | OsvVulnerability) -> str:
    """Return the sha256 hex of the canonicalized JSON representation of the payload.

    Canonicalization: ``sort_keys=True`` (stable key order at all levels),
    ``default=str`` (datetime/Decimal are serialized via ``str()``), no whitespace
    (``separators=(",", ":")``). This produces the same hash for logically equal
    payloads regardless of dictionary key order.
    """
    if isinstance(payload, OsvVulnerability):
        data: dict = payload.model_dump(mode="json")
    else:
        data = payload

    canonical = json.dumps(
        data,
        sort_keys=True,
        default=str,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _osv_to_orm_kwargs(v: OsvVulnerability) -> dict:
    """Convert OsvVulnerability into kwargs for the Vulnerability model.

    A separate function — so that both insert and update use a single mapping
    and do not drift apart.
    """
    return {
        "id": v.id,
        "aliases": list(v.aliases),
        "summary": v.summary,
        "details": v.details,
        "severity_raw": v.primary_cvss,
        "published_at": v.published,
        "modified_at": v.modified,
        "raw": v.model_dump(mode="json"),
    }


async def _latest_history_hash(session: AsyncSession, vuln_id: str) -> str | None:
    """Return the content_hash of the most recent history-row for vuln_id or None."""
    stmt = (
        select(VulnerabilityHistory.content_hash)
        .where(VulnerabilityHistory.vuln_id == vuln_id)
        .order_by(VulnerabilityHistory.observed_at.desc(), VulnerabilityHistory.id.desc())
        .limit(1)
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def _process_one(
    session: AsyncSession,
    v: OsvVulnerability,
    snapshot: dict,
    content_hash: str,
    stats: SyncStats,
) -> bool:
    """Process a single OSV record: insert / update / touch.

    The commit is done right here — per-record, so partial progress is preserved.
    An error in one record rolls back only its transaction and increments ``errors``.

    Returns:
        True if the vulnerability was inserted/updated (enrichment is needed),
        False if it was just a last_seen_at touch.
    """
    existing = await session.get(Vulnerability, v.id)
    now = datetime.now(UTC)

    if existing is None:
        # ── INSERT ──
        new_row = Vulnerability(**_osv_to_orm_kwargs(v))
        new_row.last_seen_at = now
        session.add(new_row)
        session.add(
            VulnerabilityHistory(
                vuln_id=v.id,
                snapshot=snapshot,
                content_hash=content_hash,
            )
        )
        await session.commit()
        stats.new += 1
        return True

    last_hash = await _latest_history_hash(session, v.id)
    if last_hash == content_hash:
        # ── TOUCH (only last_seen_at) ──
        existing.last_seen_at = now
        await session.commit()
        stats.unchanged += 1
        return False

    # ── UPDATE ──
    kwargs = _osv_to_orm_kwargs(v)
    for field, value in kwargs.items():
        if field == "id":
            continue
        setattr(existing, field, value)
    existing.last_seen_at = now
    session.add(
        VulnerabilityHistory(
            vuln_id=v.id,
            snapshot=snapshot,
            content_hash=content_hash,
        )
    )
    await session.commit()
    stats.updated += 1
    return True


async def sync_ecosystem(
    session: AsyncSession,
    redis: Redis,
    client: OSVClient,
    ecosystem: str,
    *,
    max_records: int | None = None,
    arq_pool: ArqRedis | None = None,
) -> SyncStats:
    """Download the OSV archive for ``ecosystem`` and incrementally update the DB.

    Args:
        session: an open SQLAlchemy async session.
        redis: async Redis client — the ``max(v.modified)`` checkpoint is written there.
        client: :class:`OSVClient` — provider of the OSV record stream.
        ecosystem: OSV ecosystem name (``"PyPI"`` / ``"npm"`` / ...).
        max_records: cap on the number of processed records (tests / rate limit).
        arq_pool: optional arq pool. If provided — an ``enrich_vuln`` job is
            enqueued for every new or changed vulnerability.
            ``None`` (default) — enrichment is not enqueued; useful in unit
            tests and during synchronous migrations.

    Returns:
        :class:`SyncStats` with the new/updated/unchanged/errors breakdown.
    """
    stats = SyncStats()
    max_modified: datetime | None = None
    processed = 0

    async for v in client.stream_ecosystem(ecosystem):
        if max_records is not None and processed >= max_records:
            break
        processed += 1

        try:
            snapshot = v.model_dump(mode="json")
            content_hash = compute_content_hash(snapshot)
        except Exception:
            logger.exception("collector.sync: failed to canonicalize OSV record")
            stats.errors += 1
            continue

        try:
            changed = await _process_one(session, v, snapshot, content_hash, stats)
        except Exception:
            logger.exception(
                "collector.sync: failed to persist vuln id=%s", getattr(v, "id", "?")
            )
            # Roll back the failed transaction so the next record can be processed.
            try:
                await session.rollback()
            except Exception:
                logger.exception("collector.sync: rollback after error also failed")
            stats.errors += 1
            continue

        # Hook into enrichment: if the record is new/changed — enqueue an arq job.
        # Errors in Redis/arq must not break sync — we log and continue.
        if changed and arq_pool is not None:
            try:
                await arq_pool.enqueue_job("enrich_vuln", v.id)
            except Exception:
                logger.exception(
                    "collector.sync: failed to enqueue enrich_vuln id=%s", v.id
                )

        if v.modified is not None and (max_modified is None or v.modified > max_modified):
            max_modified = v.modified

    if max_modified is not None:
        try:
            await redis.set(
                CHECKPOINT_KEY_TEMPLATE.format(ecosystem=ecosystem),
                max_modified.isoformat(),
            )
        except Exception:
            logger.exception("collector.sync: failed to set redis checkpoint")

    return stats


__all__ = [
    "CHECKPOINT_KEY_TEMPLATE",
    "SyncStats",
    "compute_content_hash",
    "sync_ecosystem",
]
