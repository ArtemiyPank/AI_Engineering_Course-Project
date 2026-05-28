# Vulnerability Analyzer Platform Architecture

## Overview

Vulnerability Analyzer Platform is a microservice platform for continuous
collection, enrichment, prioritization, and analysis of software package
vulnerabilities. The platform automatically pulls data from OSV, NVD, GHSA,
CISA KEV, and Exploit-DB, builds a unified vulnerability catalog in PostgreSQL,
computes a priority score (rule-based and AI-assisted via Claude), and then
correlates vulnerabilities with the dependencies of real user projects
(Trivy SCA).

The platform is deliberately split into thin FastAPI services and a single Arq
worker that performs all heavy work in the background. This yields a clear
separation of concerns and allows scaling the slowest part (the worker)
independently from the REST front.

## Topology (ASCII diagram)

```
                              ┌──────────────────────┐
                              │     Streamlit UI     │
                              │   (dashboard:8501)   │
                              └──────────┬───────────┘
                                         │ HTTP
                                         ▼
┌──────────────┐      enqueue       ┌───────────────────┐
│   External   │                    │    API Gateway    │
│   clients    │ ◄── REST/OpenAPI ──┤  (api_gateway:    │
│  (curl/HTTP) │                    │       8000)       │
└──────────────┘                    └────────┬──────────┘
                                             │
                       ┌─────────────────────┼─────────────────────┐
                       │ enqueue_job (arq)   │ SQL                 │ SQL
                       ▼                     ▼                     ▼
                ┌─────────────┐     ┌────────────────┐     ┌────────────────┐
                │    Redis    │     │   PostgreSQL   │     │   PostgreSQL   │
                │   (queue +  │     │   (catalog)    │     │  (read paths)  │
                │   cache)    │     └────────────────┘     └────────────────┘
                └──────┬──────┘
                       │ jobs / cron
                       ▼
              ┌──────────────────┐         ┌──────────────────────┐
              │   Arq Worker     │ ──────► │  External sources:   │
              │ (services.worker)│         │  OSV, NVD, GHSA,     │
              │                  │         │  CISA KEV, ExploitDB │
              │ tasks:           │         └──────────────────────┘
              │   pull_osv       │
              │   enrich_vuln    │         ┌──────────────────────┐
              │   score_vuln     │ ──────► │   Trivy CLI          │
              │   scan_project   │         │   (SCA scanner)      │
              │   rescan_all     │         └──────────────────────┘
              └──────────────────┘

   Stub services (only /healthz, ready for separate deployments):
   collector:8000, enrichment:8000, priority:8000, exposure:8000
```

## Microservices and responsibilities

| Service         | Port (host) | Responsibility                                                                                            | Status   |
|-----------------|-------------|-----------------------------------------------------------------------------------------------------------|----------|
| `api_gateway`   | 8000        | Single REST API entry point. All CRUD/read operations, manual triggers for background jobs via arq-pool.  | Active   |
| `worker`        | —           | Arq worker with tasks `pull_osv`, `enrich_vuln`, `score_vuln`, `scan_project`, `rescan_all_projects` + cron. | Active |
| `dashboard`     | 8501        | Streamlit UI on top of `api_gateway`. Displays vulnerabilities, projects, findings, priority scores.      | Active   |
| `collector`     | —           | Stub. Reserved for splitting collector logic into a dedicated service. Currently only `/healthz`.         | Stub     |
| `enrichment`    | —           | Stub. Same story — the `libs.common.enrichment` module is invoked directly by the worker for now.         | Stub     |
| `priority`      | —           | Stub. The `libs.common.priority` module is invoked by the worker and the api_gateway.                     | Stub     |
| `exposure`      | —           | Stub. Uses a dedicated `Dockerfile.exposure` with Trivy preinstalled (reserved for future split).         | Stub     |
| `postgres`      | 5432        | Main storage. Volume `pgdata`.                                                                            | Active   |
| `redis`         | —           | Arq queue, rate-limit bucket, KEV cache. Volume `redisdata`.                                              | Active   |
| `migrate`       | —           | One-shot container: `alembic upgrade head`. Other services wait for its `service_completed_successfully`. | Active   |

The actual business logic (sync/enrich/score/scan) lives in the `libs/common/`
library and is invoked from `services/worker/main.py`. The stub services
exist as ready-made "anchors" for a future physical split (if the need ever
arises for independent deployment and scaling).

## Data flow (event chain)

1. **Collect**: every 30 minutes a cron in `worker` triggers `pull_osv(ecosystem=PyPI)`.
   `libs.common.collector.sync.sync_ecosystem` queries OSV, deduplicates the
   payload via SHA-256 of the canonicalized JSON, and UPSERTs the record into
   `vulnerabilities`. Each change creates an entry in `vulnerability_history`
   (append-only). On every insert/update the collector enqueues
   `enrich_vuln(vuln_id)`.
2. **Enrich**: `worker.enrich_vuln` queries all registered sources in parallel
   (NVD/GHSA/KEV/Exploit-DB), stores the raw payload in `vulnerability_sources`,
   promotes CVSS metrics into `cvss_scores`, and the KEV flag into `kev_flags`.
   When complete — enqueue `score_vuln(vuln_id)`.
3. **Score**: `worker.score_vuln` assembles a `PriorityContext` (CVSS + KEV +
   exploits + recency) and runs the chosen `PriorityProvider`
   (`rule` or `ai`). The result is UPSERTed into `priority_scores`
   (composite PK `(vuln_id, computed_by)`).
4. **Exposure**: on `scan_project(project_id)`, the worker clones/links the
   project, runs Trivy, parses the JSON report, and UPSERTs `project_dependencies`
   + `exposure_findings`. The cron `rescan_all_projects` (daily at 02:00)
   repeats this for all projects.

## Inter-service communication

| Channel              | Technology             | Purpose                                                       |
|----------------------|------------------------|---------------------------------------------------------------|
| REST                 | FastAPI HTTP (json)    | Client ↔ `api_gateway`; `dashboard` ↔ `api_gateway`.          |
| Job queue            | Arq over Redis         | `api_gateway` enqueue → `worker` consume.                     |
| Cron                 | `arq.cron` in worker   | `pull_osv` every 30 minutes, `rescan_all_projects` daily.     |
| Cache / rate-limit   | Redis (token bucket)   | `libs.common.ratelimit`, KEV/Exploit-DB.                      |
| Filesystem           | docker volume          | `projects_workspace` (cloned projects), `trivy_db`.           |

Inside the docker-compose network, services address one another by name
(`api_gateway`, `redis`, `postgres`, …). The host publishes only 8000 and 8501.

## Persistence

* **PostgreSQL 16** — primary database (see [docs/data_model.md](data_model.md)).
  All ORM models live in `libs/common/db/models.py`, migrations in
  `migrations/versions/`. SQLAlchemy 2 is used in async mode (`asyncpg` driver).
* **Redis 7** — two roles:
  * Arq queue and job-result pool.
  * Cache for OSV checkpoints (`osv:checkpoint:<ecosystem>`), token-bucket
    rate limits (`libs.common.ratelimit`), TTL caches for KEV and Exploit-DB.

## Extensibility (plugin-style)

The platform is designed to allow adding new modules without touching the
core logic:

* **EnrichmentSource** (`libs/common/enrichment/sources.py`) — a `Protocol`
  with an `async def fetch(ctx) -> SourceResult | None` method. To add a
  new source, implement the class and wire it into `register_default_sources`
  (see [docs/extensibility.md](extensibility.md)).
* **PriorityProvider** (`libs/common/priority/base.py`) — an abstract class
  with `async def score(ctx) -> PriorityResult` and a `from_settings` factory.
  Registration: call `register(MyProvider)` in
  `libs/common/priority/__init__.py`.
* **Alembic migrations** — standard mechanism; adding a table or column is
  done via a single revision file.
