"""Arq worker entrypoint. Registers background jobs and the cron schedule.

Run (via docker-compose):
    arq services.worker.main.WorkerSettings
"""
from __future__ import annotations

import logging
import os
from pathlib import Path

from arq.connections import RedisSettings
from arq.cron import cron
from redis.asyncio import Redis
from sqlalchemy import select

from libs.common.clients.exploitdb import ExploitDBClient
from libs.common.clients.ghsa import GHSAClient
from libs.common.clients.kev import KEVClient
from libs.common.clients.nvd import NVDClient
from libs.common.clients.osv import OSVClient
from libs.common.collector.sync import sync_ecosystem
from libs.common.config import get_settings
from libs.common.db.models import Project
from libs.common.db.session import get_sessionmaker
from libs.common.enrichment import (
    InvalidVulnIdError,
    SourceClients,
    enrich_vulnerability,
    register_default_sources,
)
from libs.common.exposure import (
    ProjectCloneError,
    analyze_project,
    clone_or_link_project,
)
from libs.common.priority import (
    PriorityVulnNotFoundError,
    get_provider,
    score_vulnerability,
)
from libs.common.trivy.runner import TrivyError, TrivyRunner

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Lifecycle: startup / shutdown
# ---------------------------------------------------------------------------
async def startup(ctx: dict) -> None:  # type: ignore[type-arg]
    """Worker initialization: settings, sessionmaker, redis client, HTTP clients.

    Brings up all enrichment clients and builds the source registry.
    If the configuration has no ``GITHUB_TOKEN`` — :class:`GHSAClient` is
    not created, and :func:`register_default_sources` excludes GhsaSource
    with a warning log.
    """
    settings = get_settings()
    ctx["settings"] = settings
    ctx["db_session_maker"] = get_sessionmaker()
    # arq populates ctx["redis"] with its ArqRedis pool (which exposes
    # enqueue_job); preserve it under ``_redis`` BEFORE replacing ctx["redis"]
    # with a plain Redis client used by sources/cache.  Without this, the
    # follow-up tasks (enrich_vuln, score_vuln, scan_project) silently fail
    # to enqueue because ctx["_redis"] is None.
    if "redis" in ctx and ctx["redis"] is not None:
        ctx["_redis"] = ctx["redis"]
    ctx["redis"] = Redis.from_url(settings.redis_url, decode_responses=False)
    ctx["osv_client"] = OSVClient()

    # ── Enrichment clients ───────────────────────────────────────────────
    nvd_client = NVDClient(api_key=settings.nvd_api_key)
    ctx["nvd_client"] = nvd_client

    ghsa_client: GHSAClient | None = None
    if settings.github_token:
        ghsa_client = GHSAClient(token=settings.github_token)
        ctx["ghsa_client"] = ghsa_client
    else:
        logger.warning(
            "worker.startup: GITHUB_TOKEN missing — GHSA enrichment source disabled"
        )
        ctx["ghsa_client"] = None

    kev_client = KEVClient(redis=ctx["redis"])
    ctx["kev_client"] = kev_client

    exploitdb_client = ExploitDBClient(redis=ctx["redis"])
    ctx["exploitdb_client"] = exploitdb_client

    ctx["enrichment_sources"] = register_default_sources(
        SourceClients(
            nvd=nvd_client,
            ghsa=ghsa_client,
            kev=kev_client,
            exploitdb=exploitdb_client,
        )
    )

    # ── Exposure (Trivy) ─────────────────────────────────────────────────
    ctx["trivy_runner"] = TrivyRunner(
        binary="trivy",
        cache_dir=os.getenv("TRIVY_CACHE_DIR"),
    )
    ctx["workspace_root"] = Path(os.getenv("PROJECTS_WORKSPACE", "/workspace"))


async def shutdown(ctx: dict) -> None:  # type: ignore[type-arg]
    """Cleanly close all clients and redis."""
    for key in ("osv_client", "nvd_client", "ghsa_client", "kev_client", "exploitdb_client"):
        client = ctx.get(key)
        if client is None:
            continue
        try:
            await client.close()
        except Exception:
            logger.exception("worker.shutdown: failed to close %s", key)

    redis = ctx.get("redis")
    if redis is not None:
        try:
            await redis.aclose()
        except Exception:
            logger.exception("worker.shutdown: failed to close redis")


# ---------------------------------------------------------------------------
# Tasks
# ---------------------------------------------------------------------------
# Stub task (kept for backward compatibility / smoke tests).
async def noop(ctx: dict) -> str:  # type: ignore[type-arg]
    return "ok"


async def pull_osv(
    ctx: dict,  # type: ignore[type-arg]
    ecosystem: str = "PyPI",
    max_records: int | None = None,
) -> dict:
    """Arq task: run :func:`sync_ecosystem` for one OSV ecosystem.

    Uses resources from ``ctx`` (set up by :func:`startup`):
    ``db_session_maker``, ``redis``, ``osv_client``. Passes a reference
    to the arq pool (if available) into :func:`sync_ecosystem`, so it
    can enqueue enrichment jobs for every changed vuln.

    Returns:
        A dict with statistics: ``{"new", "updated", "unchanged", "errors"}``.
    """
    session_maker = ctx["db_session_maker"]
    redis = ctx["redis"]
    osv_client = ctx["osv_client"]
    # At runtime arq puts ``ctx['redis']`` (our Redis client) and
    # ``ctx['_redis']`` (arq pool with enqueue_job). We use the second — it
    # can enqueue_job. If for some reason it is missing — we pass None and
    # sync continues to work without the enrichment hook.
    arq_pool = ctx.get("_redis")

    async with session_maker() as session:
        stats = await sync_ecosystem(
            session=session,
            redis=redis,
            client=osv_client,
            ecosystem=ecosystem,
            max_records=max_records,
            arq_pool=arq_pool,
        )

    return stats.as_dict()


async def enrich_vuln(
    ctx: dict,  # type: ignore[type-arg]
    vuln_id: str,
) -> dict:
    """Arq task: enrich a single vulnerability from all registered sources.

    Sources are taken from ``ctx['enrichment_sources']`` (set up by
    :func:`startup`). If the vulnerability is not found in the DB — return
    a dict with status ``not_found`` (we do not fail — this is a valid case
    for a late enrichment job for a deleted record).

    Returns:
        A dict with statistics: ``EnrichmentStats.as_dict()``, or
        ``{"error": "not_found", "vuln_id": ...}``.
    """
    session_maker = ctx["db_session_maker"]
    sources = ctx.get("enrichment_sources") or []

    async with session_maker() as session:
        try:
            stats = await enrich_vulnerability(session, vuln_id, sources)
        except InvalidVulnIdError:
            logger.warning("worker.enrich_vuln: vuln_id=%s not found in DB", vuln_id)
            return {"error": "not_found", "vuln_id": vuln_id}

    # After a successful enrichment — enqueue rule-based scoring.
    # Done via the arq pool (``ctx['_redis']``), so the enrich job is not
    # blocked on re-reading the DB. If the pool is unavailable — just skip
    # (the worker can operate in degraded mode without the enqueue hook).
    arq_pool = ctx.get("_redis")
    if arq_pool is not None:
        try:
            await arq_pool.enqueue_job("score_vuln", vuln_id)
        except Exception:
            logger.exception(
                "worker.enrich_vuln: failed to enqueue score_vuln for %s", vuln_id
            )

    return {"vuln_id": vuln_id, **stats.as_dict()}


async def score_vuln(
    ctx: dict,  # type: ignore[type-arg]
    vuln_id: str,
    provider_name: str = "rule",
) -> dict:
    """Arq task: run priority scoring for a single vulnerability.

    Steps:

    1. Get the provider via :func:`get_provider` (rule is stateless,
       Claude — Phase 5).
    2. Run :func:`score_vulnerability` (build_context -> provider.score
       -> UPSERT into ``priority_scores``).
    3. If the vulnerability is missing — return ``{"error": "not_found", ...}``,
       without failing the job.

    Returns:
        A dict with the final score and metadata, or an error.
    """
    session_maker = ctx["db_session_maker"]

    try:
        provider = get_provider(provider_name)
    except ValueError as exc:
        logger.warning("worker.score_vuln: %s", exc)
        return {
            "error": "unknown_provider",
            "vuln_id": vuln_id,
            "provider": provider_name,
        }

    async with session_maker() as session:
        try:
            result = await score_vulnerability(session, vuln_id, provider)
        except PriorityVulnNotFoundError:
            logger.warning("worker.score_vuln: vuln_id=%s not found in DB", vuln_id)
            return {"error": "not_found", "vuln_id": vuln_id}

    return {
        "vuln_id": vuln_id,
        "provider": provider.name,
        "score": result.score,
        "factors": dict(result.factors),
        "reasoning": result.reasoning,
    }


async def scan_project(
    ctx: dict,  # type: ignore[type-arg]
    project_id: int,
) -> dict:
    """Arq task: run a Trivy scan of one project.

    Before the scan — :func:`clone_or_link_project` (in case of a fresh
    project or a missing workspace directory). If git fails to clone or
    Trivy crashes — return a structured dict with ``error``, without
    failing (the job stays in arq as a failed-result).

    Returns:
        ``ExposureStats.as_dict()`` or ``{"error": ..., "project_id": ...}``.
    """
    session_maker = ctx["db_session_maker"]
    runner: TrivyRunner = ctx["trivy_runner"]
    workspace_root: Path = ctx["workspace_root"]

    async with session_maker() as session:
        project = await session.get(Project, project_id)
        if project is None:
            logger.warning("worker.scan_project: project_id=%s not found", project_id)
            return {"error": "not_found", "project_id": project_id}

        # Idempotent: an already cloned/linked workspace — no-op.
        try:
            await clone_or_link_project(project, workspace_root)
        except ProjectCloneError:
            logger.exception(
                "worker.scan_project: clone/link failed for project_id=%s", project_id
            )
            return {"error": "clone_failed", "project_id": project_id}

        try:
            stats = await analyze_project(session, runner, project)
        except TrivyError as exc:
            logger.exception(
                "worker.scan_project: trivy failed for project_id=%s (rc=%s, stderr=%r)",
                project_id,
                exc.returncode,
                exc.stderr,
            )
            return {
                "error": "trivy_failed",
                "project_id": project_id,
                "returncode": exc.returncode,
            }
        except ValueError as exc:
            logger.warning("worker.scan_project: %s", exc)
            return {"error": "invalid_state", "project_id": project_id}

    # We do not auto-enqueue enrich for stub vulnerabilities: enrich runs
    # right after the collector for the whole DB, and pulling an extra pass
    # on every scan is redundant. This could be enabled later by a dedicated
    # ``enrich_stubs`` task.
    return {"project_id": project_id, **stats.as_dict()}


async def rescan_all_projects(ctx: dict) -> dict:  # type: ignore[type-arg]
    """Cron task (once a day): enqueue scan_project for each Project.

    Goes through the arq pool (``ctx['_redis']``) — if it is unavailable,
    we just log a warning. Returns the number of enqueued jobs.
    """
    session_maker = ctx["db_session_maker"]
    arq_pool = ctx.get("_redis")

    if arq_pool is None:
        logger.warning(
            "worker.rescan_all_projects: arq pool unavailable, skipping enqueue"
        )
        return {"enqueued": 0, "skipped": True}

    async with session_maker() as session:
        rows = (await session.execute(select(Project.id))).scalars().all()

    enqueued = 0
    for project_id in rows:
        try:
            await arq_pool.enqueue_job("scan_project", project_id)
            enqueued += 1
        except Exception:
            logger.exception(
                "worker.rescan_all_projects: failed to enqueue project_id=%s",
                project_id,
            )

    return {"enqueued": enqueued, "total_projects": len(rows)}


# ---------------------------------------------------------------------------
# WorkerSettings (arq picks the class by name, do not rename).
# ---------------------------------------------------------------------------
def _redis_settings() -> RedisSettings:
    settings = get_settings()
    return RedisSettings.from_dsn(settings.redis_url)


class WorkerSettings:
    """arq worker settings. The class name is important — docker-compose references it."""

    functions = [
        noop,
        pull_osv,
        enrich_vuln,
        score_vuln,
        scan_project,
        rescan_all_projects,
    ]
    # Every 30 minutes (at :00 and :30) — pull_osv for PyPI.
    # Once a day at 02:00 — rescan_all_projects (a fresh Trivy pass over all).
    cron_jobs = [
        cron(
            pull_osv,
            hour=None,
            minute={0, 30},
        ),
        cron(
            rescan_all_projects,
            hour={2},
            minute={0},
        ),
    ]
    on_startup = startup
    on_shutdown = shutdown
    redis_settings = _redis_settings()
    max_jobs = 10
    job_timeout = 600  # 10 minutes — for long enrichment jobs.
    keep_result = 3600
