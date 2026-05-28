# Background Jobs (Arq Worker)

The platform runs all background work through a single Arq worker
process (`services/worker/main.py:WorkerSettings`). Job orchestration
is via `arq.connections.ArqRedis.enqueue_job`, **not** raw Redis
pub/sub — this gives retries, visibility, and dead-letter for free.

For the worker image / compose wiring see `../docs/deployment.md`.
This note documents the *tasks*, their *schedules*, and the
*event chains* between them.

## Tasks

| Function | Trigger | Args | Notes |
|---|---|---|---|
| `pull_osv` | cron `{0, 30} * * * *` + manual via `POST /v1/sync/osv` | `ecosystem="PyPI"`, `max_records=None` | OSV ecosystem incremental sync |
| `enrich_vuln` | auto-enqueued by `pull_osv` on every insert/update + manual via `POST /v1/enrich/{id}` | `vuln_id: str` | Fan-out across all registered `EnrichmentSource`s |
| `score_vuln` | auto-enqueued by `enrich_vuln` on success + manual via `POST /v1/score/{id}` | `vuln_id: str`, `provider_name="rule"` | Provider chosen from registry (`rule` or `claude`) |
| `scan_project` | manual via `POST /v1/projects/{id}/scan` + by `rescan_all_projects` cron | `project_id: int` | Clones/links + runs Trivy + writes findings |
| `rescan_all_projects` | cron `0 2 * * *` (daily 02:00) | none | Enqueues `scan_project` for every project |
| `noop` | none | none | Stub task kept for arq smoke-tests |

## Cron schedule

| Task | Schedule | Defined in |
|---|---|---|
| `pull_osv` | every 30 min (minute = `{0, 30}`) | `services/worker/main.py:WorkerSettings.cron_jobs` |
| `rescan_all_projects` | daily at 02:00 | `services/worker/main.py:WorkerSettings.cron_jobs` |

Both crons currently live in the **main** worker process. There is a
commented-out `scheduler` service in `docker/docker-compose.yml`
reserved for splitting cron from job execution; not enabled.

## Event chain

```
cron pull_osv             POST /v1/sync/osv
       │                          │
       ▼                          ▼
   pull_osv(ecosystem=PyPI)  ◄────┘
       │
       │ for each INSERT/UPDATE of vulnerabilities row:
       │     arq_pool.enqueue_job("enrich_vuln", vuln_id)
       ▼
   enrich_vuln(vuln_id)
       │
       │ on successful enrich → upsert vulnerability_sources,
       │ cvss_scores, kev_flags. Then:
       │     arq_pool.enqueue_job("score_vuln", vuln_id)
       ▼
   score_vuln(vuln_id, provider_name="rule")
       │
       │ get_provider(provider_name).score(ctx)
       │ → upsert priority_scores (vuln_id, computed_by)


cron rescan_all_projects        POST /v1/projects/{id}/scan
        │                                  │
        ▼                                  ▼
   rescan_all_projects()              scan_project(project_id)
        │                                  ▲
        │  for project_id in projects:     │
        │     enqueue scan_project ────────┘
```

## How tasks find arq's pool

Arq populates `ctx["redis"]` with its `ArqRedis` instance (which
exposes `enqueue_job`). The worker's `startup()` overrides
`ctx["redis"]` with a plain `redis.asyncio.Redis` client used by
sources / cache / token bucket, so the original arq pool must be
preserved first:

```python
async def startup(ctx: dict) -> None:
    # arq put its ArqRedis pool at ctx["redis"]; preserve it
    # before overwriting with our plain Redis client.
    if "redis" in ctx and ctx["redis"] is not None:
        ctx["_redis"] = ctx["redis"]
    ctx["redis"] = Redis.from_url(settings.redis_url, decode_responses=False)
    ...
```

All follow-up enqueues use `ctx["_redis"]`. **If you ever rename
this key, every event-chain hop breaks silently** — there is no
runtime error, the queue just stays empty. The 2026-05-28 session
log records this as the single most expensive bug of the project
(~3 hours wasted).

## Worker resources (set up in `startup`)

| Key | Value | Purpose |
|---|---|---|
| `ctx["settings"]` | `Settings` instance | Config snapshot |
| `ctx["db_session_maker"]` | `async_sessionmaker[AsyncSession]` | DB sessions |
| `ctx["redis"]` | plain `redis.asyncio.Redis` | KEV/EDB cache, OSV checkpoint |
| `ctx["_redis"]` | arq's `ArqRedis` | `enqueue_job` for follow-up tasks |
| `ctx["osv_client"]` | `OSVClient` | OSV bulk + per-vuln fetch |
| `ctx["nvd_client"]` | `NVDClient` | NVD enrichment |
| `ctx["ghsa_client"]` | `GHSAClient` or `None` | GHSA enrichment; `None` if no `GITHUB_TOKEN` |
| `ctx["kev_client"]` | `KEVClient` | KEV enrichment |
| `ctx["exploitdb_client"]` | `ExploitDBClient` | Exploit-DB enrichment |
| `ctx["enrichment_sources"]` | `list[EnrichmentSource]` | Source registry consumed by `enrich_vuln` |
| `ctx["trivy_runner"]` | `TrivyRunner` | Subprocess wrapper for Trivy |
| `ctx["workspace_root"]` | `Path` (`/workspace`) | Where projects are cloned/linked |

## Worker tuning knobs

`WorkerSettings`:

```python
max_jobs    = 10        # concurrent jobs per worker process
job_timeout = 600       # seconds; long enough for Trivy first-DB-pull
keep_result = 3600      # seconds; result TTL in Redis
```

The Trivy first-DB-pull alone can be ~60 s, so `job_timeout` is set
generously. Enrichment jobs typically finish in <1 s.
