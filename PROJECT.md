# Vulnerability Analyzer Platform — Project Documentation

> Comprehensive documentation of the Vulnerability Analyzer Platform — an
> AI-augmented, microservice-based system for continuous discovery,
> enrichment, prioritization, and project-exposure analysis of software
> vulnerabilities. Course project for AI Engineering.

---

## Table of Contents

1. [Project Goals](#1-project-goals)
2. [Architecture Overview](#2-architecture-overview)
3. [Microservices and Responsibilities](#3-microservices-and-responsibilities)
4. [Data Flow and Background Pipeline](#4-data-flow-and-background-pipeline)
5. [Data Model](#5-data-model)
6. [External Source Clients](#6-external-source-clients)
7. [Priority Engine (Rule + AI)](#7-priority-engine-rule--ai)
8. [Exposure Analysis (Trivy)](#8-exposure-analysis-trivy)
9. [REST API Reference](#9-rest-api-reference)
10. [Dashboard](#10-dashboard)
11. [Configuration (Environment Variables)](#11-configuration-environment-variables)
12. [Deployment](#12-deployment)
13. [Testing Strategy](#13-testing-strategy)
14. [End-to-End Verification](#14-end-to-end-verification)
15. [Extensibility Guide](#15-extensibility-guide)
16. [Operational Runbook](#16-operational-runbook)
17. [Known Limitations and Future Work](#17-known-limitations-and-future-work)
18. [Repository Layout](#18-repository-layout)

---

## 1. Project Goals

The platform implements a small but production-shaped vulnerability management
system. Its goals, in order of priority:

| # | Goal | Implementation |
|---|---|---|
| 1 | Continuously ingest published vulnerabilities | OSV.dev incremental sync, content-hash change detection, append-only history |
| 2 | Enrich raw OSV records with broader threat intelligence | NVD (CVSS), GitHub Advisory Database (GHSA), CISA KEV catalog, Exploit-DB |
| 3 | Compute a meaningful priority score per vulnerability | Deterministic rule engine + pluggable AI provider (Claude opus-4-7) |
| 4 | Tell users which of *their* projects are affected | Trivy-based SCA scans, join with our vuln DB |
| 5 | Stay extensible | Plug-in `EnrichmentSource` and `PriorityProvider` registries |
| 6 | Run locally on a developer laptop | Single `docker compose up`, no cloud dependencies for core features |

The system is **not** a SAST tool, not a sandbox, and does not execute user
project code. Trivy is used only to parse manifests/lock-files.

---

## 2. Architecture Overview

```
                     +---------------------------+
                     |    Streamlit Dashboard    |
                     +-------------+-------------+
                                   | HTTP
                     +-------------v-------------+
                     |  API Gateway (FastAPI)    |  <-- OpenAPI, /healthz
                     +--+----+----+----+----+----+
                        |    |    |    |    |   REST sync
        +---------------+    |    |    |    +-----------------+
        v                    v    v    v                      v
   +---------+   +-----------+ +----------+ +---------+
   |Collector|   |Enrichment | |Priority  | |Exposure |
   | (stub)  |   | (stub)    | |(stub)    | |(stub)   |
   +---------+   +-----------+ +----------+ +---------+
        Real work is done in libs/common/, called by the worker.
        Service containers are kept as `/healthz` stubs to make the
        topology match a real microservice deployment.

        +-------------+  +---------+   +---------------+
        |  Postgres   |  |  Redis  |   | Named volumes |
        | source of   |  | (Arq    |   | trivy_db,     |
        | truth       |  | broker, |   | projects_ws,  |
        |             |  | cache,  |   | pgdata        |
        +-------------+  | rate    |   +---------------+
                         | limit)  |
                         +----+----+
                              |
                       +------v---------+
                       |  Arq worker    |
                       |  + cron        |  pull_osv every 30 min,
                       |                |  rescan_all_projects daily
                       +----------------+
```

**Design philosophy:** the *real* business logic lives in shared library
packages under `libs/common/` and is exercised from a single Arq worker
process. The per-service FastAPI containers (collector / enrichment /
priority / exposure) currently expose only `/healthz`, but are kept in
the compose topology so the architecture can be split into independently
deployable services later without changing the data flow.

The **API Gateway** is the only entry point for external clients; it talks
to Postgres directly for reads and to Redis (via Arq) to enqueue work.

---

## 3. Microservices and Responsibilities

| Service | Image | Purpose | External port |
|---|---|---|---|
| **postgres** | `postgres:16-alpine` | Source of truth | 5432 |
| **redis** | `redis:7-alpine` | Arq broker, KEV/EDB cache, rate-limit token buckets | — |
| **migrate** | `docker-migrate` | One-shot `alembic upgrade head` | — |
| **api_gateway** | `docker-api_gateway` | Public REST API + OpenAPI docs | **8000** |
| **collector** | `docker-collector` | Health stub (work performed by worker) | — |
| **enrichment** | `docker-enrichment` | Health stub | — |
| **priority** | `docker-priority` | Health stub | — |
| **exposure** | `docker-exposure` | Health stub; ships Trivy CLI + git | — |
| **worker** | `docker-worker` (Trivy image) | Arq worker — runs all background tasks and cron | — |
| **dashboard** | `docker-dashboard` | Streamlit UI | **8501** |

Worker uses the same image as exposure (`Dockerfile.exposure`) because it
needs the Trivy binary for `scan_project`.

---

## 4. Data Flow and Background Pipeline

All five tasks are registered in `services.worker.main.WorkerSettings.functions`:

```
pull_osv(ecosystem="PyPI", max_records=None)
   │  cron: minute={0, 30}
   ▼
enrich_vuln(vuln_id)   ← enqueued once per inserted/changed vuln
   ▼
score_vuln(vuln_id, provider="rule")   ← enqueued after a successful enrich
                                         provider switchable to "claude"
scan_project(project_id)
   │  manual via POST /v1/projects/{id}/scan
   │  + cron rescan_all_projects daily at 02:00
   ▼
ExposureFinding + ProjectDependency rows
```

Inter-task hand-off is done by **enqueueing follow-up Arq jobs**, not by raw
Redis pub/sub. This gives us retries, visibility, and dead-letter behavior
for free. The arq pool is preserved in `ctx["_redis"]` at worker startup
(`services/worker/main.py:50–69`); the plain `Redis` client used by sources
and the rate-limiter lives at `ctx["redis"]`.

**Change detection.** Each OSV payload is hashed (sha256 over canonical
JSON) and stored on the `vulnerability_history` row. The collector
inserts/updates the parent `vulnerabilities` row only when the hash differs
from the most recent history snapshot, and only then enqueues `enrich_vuln`.
Idempotent re-runs do not cause duplicate work.

---

## 5. Data Model

Nine tables, four Alembic migrations. JSONB is used liberally so external
source payloads can evolve without schema migrations.

| Migration | Table | Purpose |
|---|---|---|
| `0001_initial_schema` | `vulnerabilities` | Latest-known state of a vuln |
| `0001_initial_schema` | `vulnerability_history` | Append-only audit log of changes |
| `0001_initial_schema` | `vulnerability_sources` | Raw payload per external source (osv/nvd/ghsa/kev/exploitdb/trivy) |
| `0002_enrichment_tables` | `cvss_scores` | Promoted CVSS data (typed columns for sort/filter) |
| `0002_enrichment_tables` | `kev_flags` | Membership flag for the CISA KEV catalog |
| `0003_priority_scores` | `priority_scores` | Computed score per (vuln_id, provider) |
| `0004_projects_exposure` | `projects` | User-registered projects |
| `0004_projects_exposure` | `project_dependencies` | Dependencies parsed from manifest/lock files |
| `0004_projects_exposure` | `exposure_findings` | (project, vuln, dependency) tuples Trivy surfaced |

Key constraints:

- `vulnerability_sources` PK = `(vuln_id, source)` — at most one row per source.
- `cvss_scores` PK = `(vuln_id, version)` — multiple CVSS versions per vuln.
- `kev_flags` PK = `vuln_id` (one row per vuln).
- `priority_scores` PK = `(vuln_id, computed_by)` — `rule` and `ai` scores coexist.
- `project_dependencies` UNIQUE = `(project_id, ecosystem, package, version, manifest_path)`.
- `exposure_findings` UNIQUE = `(project_id, vuln_id, dependency_id)`; `dependency_id` is `ON DELETE SET NULL`.
- All FKs to `vulnerabilities.id` and `projects.id` use `ON DELETE CASCADE`.

See `migrations/versions/000{1..4}_*.py` for the DDL and
`docs/data_model.md` for an ER diagram (Mermaid).

---

## 6. External Source Clients

Each client lives in `libs/common/clients/<name>.py` and uses **async httpx**
+ **tenacity** for retries (3 attempts, exponential backoff, retry only on
5xx + transport errors). All clients implement an async context manager and
expose explicit `close()` for graceful shutdown.

| Client | Endpoint | Auth | Rate limit | Cache |
|---|---|---|---|---|
| `OSVClient` | `api.osv.dev/v1/vulns/{id}`; `osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip` | none | none | per-ecosystem checkpoint in Redis |
| `NVDClient` | `services.nvd.nist.gov/rest/json/cves/2.0` | optional `apiKey` header | 5/30s anon, 50/30s with key | tenacity backoff |
| `GHSAClient` | `api.github.com/graphql` (POST) | **required** `Bearer <token>` | 5000 pts/h | tenacity backoff |
| `KEVClient` | `www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | none | once per 6h | Redis `kev:catalog` (raw JSON) + in-memory parsed index |
| `ExploitDBClient` | `gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv` | none | once per 24h | Redis `exploitdb:catalog` (raw CSV bytes) + in-memory index |

A shared **Redis token-bucket** (`libs/common/ratelimit.py`) is available
for inter-instance rate limiting; it uses a Lua script for atomicity and
is currently exercised by the test suite (`fakeredis[lua]`) but not wired
into the production NVD/GitHub paths (those rely on tenacity backoff).

---

## 7. Priority Engine (Rule + AI)

Located under `libs/common/priority/`. The protocol is intentionally small:

```python
class PriorityProvider(abc.ABC):
    name: ClassVar[str]

    @classmethod
    def from_settings(cls, settings: Settings) -> "PriorityProvider":
        return cls()

    @abc.abstractmethod
    async def score(self, ctx: PriorityContext) -> PriorityResult:
        ...
```

`PriorityContext` carries: CVSS scores (all versions), KEV flag,
`exploit_count`, `has_public_poc` heuristic, `modified_at`,
`published_at`, summary, aliases. `PriorityResult` is
`(score: float, factors: dict, reasoning: str)`.

### `RulePriorityProvider` — deterministic, default

```
base       = highest CVSS base_score (V4 → V3.1 → V3.0 → V2; default 5.0)
multiplier = 1.0
            * 1.5   if vuln is in KEV
            * 1.2   if KEV.ransomware_use is True
            * 1.2   if exploit_count > 0
            * 1.1   if has_public_poc (only when no exploit)
            * 1.1   if modified within last 7 days
score      = clamp(base * multiplier, 0, 10)
```

Worst case at default base: `5.0 × 1.5 × 1.2 × 1.2 × 1.1 = 11.88` → clamp to
`10.0`, with `factors["clamped"] = True`.

### `ClaudePriorityProvider` — AI, opt-in

Anthropic SDK, `claude-opus-4-7`. Uses **prompt caching** (`cache_control:
ephemeral`) on the system prompt and **forced tool use** for structured
output: the model must invoke `submit_score(score, factors, reasoning)`.
On out-of-range scores the provider clamps to `[0, 10]` and records
`raw_score` and `clamped` in `factors`.

The provider is **lazy-registered**: only the class lives in the registry,
and an instance is built via `from_settings()` when a task requests it —
so importing `libs.common.priority` does not require an API key.

### Registry

`libs/common/priority/registry.py` keeps a `dict[name, type[Provider]]`.
`get_provider(name)` returns a fresh instance via `from_settings()`.
Selecting the provider per request is done by the API
(`POST /v1/score/{vuln_id}?provider=ai`) or by the worker
(`score_vuln(vuln_id, provider="rule")`).

---

## 8. Exposure Analysis (Trivy)

Two pieces:

- **`TrivyRunner`** (`libs/common/trivy/runner.py`) — async wrapper over
  `trivy fs --format json --quiet <path>` via
  `asyncio.create_subprocess_exec` (no `shell=True`). Supports `--cache-dir`,
  `--offline-scan`, configurable timeout with `process.kill()` on
  expiry. Parses stdout as `TrivyReport`.
- **`analyze_project`** (`libs/common/exposure/analyze.py`) — orchestrates:
  1. `clone_or_link_project(project, workspace_root)` — `git clone --depth 1`
     for git, symlink (or in-place reuse if `location == workspace_path`)
     for local.
  2. `TrivyRunner.scan_fs(path)` → `TrivyReport`.
  3. For each parsed package: upsert `project_dependencies` (`ON CONFLICT
     DO NOTHING`).
  4. For each Trivy vulnerability: if absent in our `vulnerabilities`
     table, insert a stub row with `raw={...trivy payload..., source:
     "trivy"}` so the FK constraint of `exposure_findings` is satisfied.
     Stub rows are picked up by the next enrichment cycle (manually or
     via cron).
  5. Insert `exposure_findings` (`ON CONFLICT DO NOTHING`).
  6. Update `projects.last_scanned_at`.

`ExposureStats` returned by `analyze_project`:
`packages_seen`, `findings_new`, `findings_existing`, `vulns_referenced`,
`vulns_unknown`.

The Trivy DB itself (~700 MB) is cached in the named volume `trivy_db`
mounted into the `worker` and `exposure` containers. The first scan
populates the cache; subsequent scans are fast.

---

## 9. REST API Reference

Base URL: `http://localhost:8000`. OpenAPI: `/docs` (Swagger UI) and
`/openapi.json`. All endpoints return JSON.

### Health

| Method | Path | Returns |
|---|---|---|
| `GET` | `/healthz` | `{"status": "ok", "service": "api_gateway", "version": "0.1.0"}` |
| `GET` | `/readyz` | `{"status": "ready", "service": "api_gateway"}` |

### Vulnerabilities

| Method | Path | Description |
|---|---|---|
| `GET` | `/v1/vulnerabilities` | List with optional `limit`, `offset`, `search`, `order_by={priority,modified_at}`, `provider={rule,ai}` |
| `GET` | `/v1/vulnerabilities/{id}` | Full detail: raw OSV, CVSS list, KEV flag, history count, source names, all stored priority scores |

When `order_by=priority` the gateway LEFT-JOINs `priority_scores` filtered
by `provider` and sorts `score DESC NULLS LAST, modified_at DESC` as the
tiebreaker. Vulns without a score for the chosen provider still show up.

### Background jobs

| Method | Path | Description |
|---|---|---|
| `POST` | `/v1/sync/osv?ecosystem=PyPI&max_records=N` | Enqueue `pull_osv` |
| `POST` | `/v1/enrich/{vuln_id}` | Enqueue `enrich_vuln` |
| `POST` | `/v1/score/{vuln_id}?provider=rule` | Enqueue `score_vuln` |

All three return `{"job_id": "...", "status": "queued"}` on success, or
HTTP 503 if the Arq pool is unavailable.

### Projects

| Method | Path | Description |
|---|---|---|
| `POST` | `/v1/projects` | Register `{name, source_type: "local"|"git", location}` |
| `GET` | `/v1/projects` | List of projects with metadata |
| `GET` | `/v1/projects/{id}` | Single project |
| `DELETE` | `/v1/projects/{id}` | Remove project + workspace dir (cascade removes deps/findings) |
| `GET` | `/v1/projects/{id}/findings?limit=&offset=` | Findings with joined vuln summary, severity, package, version |
| `POST` | `/v1/projects/{id}/scan` | Enqueue `scan_project` |

Status codes: `200`, `201`, `204`, `404` (unknown id), `409` (project name
conflict), `422` (validation), `503` (Arq pool down).

---

## 10. Dashboard

Streamlit app at `http://localhost:8501`. Four pages:

- **Overview** — gateway health + manual OSV sync button.
- **Vulnerabilities** — paginated table, sort by priority/modified,
  full-text search, provider switch (`rule|ai`), click to inspect
  detail (CVSS + KEV + sources + reasoning), one-click rescore.
- **Projects** — register form (name, source_type, location), table of
  projects, per-row scan/delete buttons.
- **Exposure findings** — project picker → table of findings with
  package/version/severity/status.

All pages call the API gateway via `httpx`; the dashboard holds no
persistent state of its own.

---

## 11. Configuration (Environment Variables)

The runtime is driven by `pydantic-settings`. Values are loaded from
`.env` (compose) or the host environment. See `.env.example` for the
canonical list.

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `DATABASE_URL` | yes | `postgresql+asyncpg://vuln:vuln@postgres:5432/vuln_analyzer` | SQLAlchemy async DSN |
| `REDIS_URL` | yes | `redis://redis:6379/0` | Arq broker + cache |
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | for the `postgres` container | `vuln` / `vuln` / `vuln_analyzer` | Read by the alpine Postgres image |
| `NVD_API_KEY` | no | empty | Raises NVD rate limit from 5/30s to 50/30s |
| `GITHUB_TOKEN` | no (but required for GHSA enrichment) | empty | GitHub PAT, scope `public_repo` + `read:org` |
| `ANTHROPIC_API_KEY` | no (required for `PRIORITY_PROVIDER=claude`) | empty | Claude API key |
| `PRIORITY_PROVIDER` | no | `rule` | `rule` or `claude` |
| `COLLECTOR_URL` … `API_GATEWAY_URL` | no | per-service compose names | Internal service URLs (currently unused — gateway hits DB directly) |
| `LOG_LEVEL` | no | `INFO` | Loglevel for structlog/stdlib |
| `ENVIRONMENT` | no | `development` | `development`/`staging`/`production` |
| `TRIVY_CACHE_DIR` | no | `/home/app/.cache/trivy` | Trivy DB cache (mounted volume) |
| `PROJECTS_WORKSPACE` | no | `/workspace` | Worker workspace path (mounted volume) |

A missing `ANTHROPIC_API_KEY` is fatal at construction time **only** when
`PRIORITY_PROVIDER=claude`; with `rule` (the default) the platform runs
without any external API key.

---

## 12. Deployment

### Prerequisites

- Docker Desktop (or any Docker engine ≥ 24) and `docker compose`.
- ~3 GB free disk: ~1 GB for images, ~700 MB for the Trivy DB once warm.
- Ports `8000` and `8501` available on the host. The compose file also
  exposes `5432` for direct DB access; remove if you don't need it.

### One-time setup

```bash
git clone <repo>
cd AI_Engineering_Course-Project
cp .env.example .env
# Edit .env: at minimum ANTHROPIC_API_KEY (only if you want AI scoring)
# and GITHUB_TOKEN (only if you want GHSA enrichment).
```

### Run

```bash
make up        # docker compose -f docker/docker-compose.yml up --build -d
make logs      # follow logs across all services
make down      # docker compose down
make demo      # walk-through: sync OSV → register project → scan → summary
```

The first `make up` build takes ~5 minutes (downloading slim Python image,
installing pip deps, downloading the Trivy binary). Subsequent builds reuse
layer cache. The very first `scan_project` is slow (~30–60 s) because
Trivy downloads its DB into the `trivy_db` volume; later scans take ~5 s.

### Verify

```
http://localhost:8000/docs    # Swagger UI
http://localhost:8000/healthz # {"status":"ok"...}
http://localhost:8501         # Streamlit UI
```

### Local development (no Docker)

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest                      # 339 unit tests
pytest -m integration       # needs Docker daemon (testcontainers)
pytest -m e2e               # needs Docker daemon
```

Run a service directly:

```bash
export DATABASE_URL=postgresql+asyncpg://vuln:vuln@localhost:5432/vuln_analyzer
export REDIS_URL=redis://localhost:6379/0
uvicorn services.api_gateway.app.main:app --reload
arq services.worker.main.WorkerSettings
streamlit run services/dashboard/app.py
```

---

## 13. Testing Strategy

### Test pyramid

| Tier | Count | What it does | Marker | Dependencies |
|---|---|---|---|---|
| Unit | **339** | Pure logic, mocked HTTP via `respx`, mocked Anthropic via `AsyncMock`, mocked Trivy via `AsyncMock`, mocked Redis via `fakeredis[lua]` | none | none |
| Integration | ~32 | Real Postgres + Redis via `testcontainers`, FastAPI through `TestClient` | `@pytest.mark.integration` | Docker daemon |
| E2E | 1 | Whole pipeline (collect → enrich → score-rule → score-AI → register → scan) against testcontainers, every external HTTP/SDK mocked | `@pytest.mark.e2e` | Docker daemon |

### What's covered

- Every external client has parsing tests (against realistic JSON
  fixtures in `tests/fixtures/`) and a retry-on-5xx test.
- The collector has change-detection tests (insert / unchanged / updated)
  using a deterministic content-hash fixture.
- The enrichment core handles missing-vuln, partial-source-failure, and
  idempotent re-runs.
- The rule provider has a table-driven test covering every multiplier.
- The Claude provider mocks the SDK at the `messages.create` level and
  asserts prompt-caching, tool-use, and clamping.
- The Trivy runner has tests for success, non-zero exit, invalid JSON,
  custom cache dir, offline mode, and timeout (with
  `process.kill()` assertion).
- The API has integration tests for pagination, search, priority sort,
  detail aggregates, and validation errors.

### Running

```bash
pytest tests/unit -q                       # ~16 s, no Docker
pytest tests/integration -m integration    # needs Docker
pytest tests/e2e -m e2e                    # needs Docker
ruff check .                               # static analysis
```

---

## 14. End-to-End Verification

The platform was verified by running the live stack and exercising the
public API. Below is a transcript of the test session.

### Stack health

```
$ docker compose -f docker/docker-compose.yml ps
NAME                STATUS                       PORTS
docker-postgres-1   Up (healthy)                 0.0.0.0:5432->5432/tcp
docker-redis-1      Up (healthy)
docker-api_gateway-1 Up (healthy)                0.0.0.0:8000->8000/tcp
docker-worker-1     Up
docker-dashboard-1  Up (healthy)                 0.0.0.0:8501->8501/tcp
# + collector / enrichment / priority / exposure (all healthy)
```

### Vulnerability ingestion

```
$ curl -X POST 'http://localhost:8000/v1/sync/osv?ecosystem=crates.io&max_records=10'
{"ecosystem":"crates.io","job_id":"b8732c4b04ce4bd090357a26aacb3349","status":"queued"}

# worker log:
pull_osv  ●  {'new': 10, 'updated': 0, 'unchanged': 0, 'errors': 0}
enrich_vuln × 10  ●  (auto-triggered by collector hook)
score_vuln  × 10  ●  (auto-triggered by enrichment hook)
```

### API output (sorted by priority)

```
$ curl 'http://localhost:8000/v1/vulnerabilities?limit=1&order_by=priority' | jq '.items[0]'
{
  "id": "GHSA-22q8-ghmq-63vf",
  "aliases": ["RUSTSEC-2024-0013"],
  "summary": "libgit2-sys affected by memory corruption ...",
  "severity_raw": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
  "priority_score": 8.6,
  "priority_provider": "rule",
  "priority_factors": {
    "clamped": false,
    "base_cvss": 8.6,
    "multiplier": 1.0,
    "base_cvss_version": "3.1"
  }
}
```

### Project registration + scan

```
$ curl -X POST 'http://localhost:8000/v1/projects' \
       -H 'Content-Type: application/json' \
       -d '{"name":"test_project","source_type":"local","location":"/workspace/test_project"}'
{"id":1,"name":"test_project","source_type":"local",
 "location":"/workspace/test_project","workspace_path":"/workspace/test_project",
 "created_at":"...", "last_scanned_at":null}

# place a vulnerable package-lock.json (lodash 4.17.0) into /workspace/test_project
$ curl -X POST 'http://localhost:8000/v1/projects/1/scan'
{"project_id":1,"job_id":"f7bd...","status":"queued"}

# worker log:
scan_project  ●  {'project_id':1,'packages_seen':1,'findings_new':10,
                  'findings_existing':0,'vulns_referenced':10,'vulns_unknown':10}
```

### Findings

```
$ curl 'http://localhost:8000/v1/projects/1/findings' | jq '.items[0]'
{
  "id": 10,
  "project_id": 1,
  "vuln_id": "CVE-2018-3721",
  "dependency_id": 1,
  "status": "open",
  "vuln_summary": "lodash: Prototype pollution in utilities function",
  "vuln_severity": "LOW",
  "package": "lodash",
  "version": "4.17.0"
}
```

### Static checks

```
ruff check .                       → All checks passed!
pytest tests/unit -q  (run 1/3)    → 339 passed in 16.43s
pytest tests/unit -q  (run 2/3)    → 339 passed in 16.10s
pytest tests/unit -q  (run 3/3)    → 339 passed in 16.11s
grep -rln '[а-яА-Я]' libs services tests migrations docs  → (none)
```

### What this proves

| Pipeline stage | Verified |
|---|---|
| Docker compose builds and brings every service to `healthy` | ✅ |
| Alembic upgrade applies 4 migrations on fresh Postgres | ✅ |
| `pull_osv` writes vulnerabilities + history rows | ✅ |
| Enrichment job is enqueued by the collector hook | ✅ |
| Enrichment fetches from available sources and writes `vulnerability_sources` | ✅ |
| Score job is enqueued by the enrichment hook | ✅ |
| Rule provider writes `priority_scores` with proper factor breakdown | ✅ |
| API gateway returns sorted, paginated, joined data | ✅ |
| Project registration + clone/link works for `source_type=local` | ✅ |
| `scan_project` runs real Trivy and produces 10 findings for `lodash 4.17.0` | ✅ |
| Findings are joined with vulnerability rows and surfaced via API | ✅ |
| Dashboard serves HTTP 200 | ✅ |
| 339 unit tests pass deterministically (3 consecutive runs) | ✅ |
| `ruff` is clean across the whole codebase | ✅ |

---

## 15. Extensibility Guide

### Add a new enrichment source

1. Implement a Pydantic schema in `libs/common/schemas/<source>.py`.
2. Implement an async client in `libs/common/clients/<source>.py` (httpx
   + tenacity + context manager; copy `osv.py` as a template).
3. Implement an `EnrichmentSource` in `libs/common/enrichment/sources.py`:

   ```python
   class MySource:
       name = "my_source"
       async def fetch(self, ctx: EnrichmentContext) -> SourceResult | None:
           ...
   ```

4. Extend `SourceClients` with a new field and register the source in
   `register_default_sources`.
5. Instantiate the client in `services.worker.main.startup` and add it
   to `ctx["enrichment_sources"]`.
6. Write a unit test that mocks the source via respx; an integration test
   that exercises the full path is optional but nice.

### Add a new priority provider

1. Subclass `PriorityProvider` in `libs/common/priority/<name>.py`:

   ```python
   class MyProvider(PriorityProvider):
       name: ClassVar[str] = "my"

       @classmethod
       def from_settings(cls, settings: Settings) -> "MyProvider":
           # raise ValueError early if settings are insufficient
           return cls(...)

       async def score(self, ctx: PriorityContext) -> PriorityResult:
           ...
   ```

2. Register it: in `libs/common/priority/__init__.py` add
   `register(MyProvider)`.
3. The API will accept `?provider=my` and the worker `score_vuln(provider="my")`
   automatically — `get_provider("my")` does the lookup.
4. If the API gateway router exposes `provider` as `Literal[...]`,
   widen the literal in `libs/common/schemas/vulnerability.py` and
   `services/api_gateway/app/routers/vulnerabilities.py`.

### Add a new Alembic migration

```bash
source .venv/bin/activate
alembic revision -m "describe the change"
# Edit migrations/versions/<rev>_<slug>.py manually (we do not autogenerate
# in this project — autogenerate against a live DB tends to drift).
alembic upgrade head        # against the running stack
# or rebuild the migrate container:
docker compose up -d migrate
```

---

## 16. Operational Runbook

### Stack won't come up

- `docker compose logs migrate` → `FAILED: No 'script_location' key found in configuration.`
  → `alembic.ini` isn't in the image; rebuild after pulling latest.
- `docker compose logs migrate` → connection refused → Postgres healthcheck
  is still flapping; rerun `make up`.

### `pull_osv` succeeds but no priority scores appear

- Check `worker` logs for `enrich_vuln`/`score_vuln` lines. If none are
  visible, the hook isn't firing — verify that
  `services/worker/main.py:startup` preserves `ctx["redis"]` into
  `ctx["_redis"]` BEFORE replacing it (this fix was applied — make sure
  your build is current).
- Without `ANTHROPIC_API_KEY` the AI provider is disabled but the rule
  provider should always produce scores. If `score_vuln` runs but
  `priority_score` remains `null` in the API, the request specified
  `provider=ai` (which is disabled).

### `scan_project` fails with `Permission denied: '/workspace'`

- The `worker` container needs the `projects_workspace` volume mounted at
  `/workspace`, and the volume should be owned by UID 1000. Both fixed
  in `docker/Dockerfile.python` (`mkdir + chown /workspace`) and
  `docker/docker-compose.yml` (added volume to `worker`).

### `scan_project` fails with `trivy: not found`

- The `worker` container must use `Dockerfile.exposure` (which ships
  Trivy), not `Dockerfile.python`. Already fixed in compose.

### NVD/GitHub rate-limit errors

- NVD anon limit is 5/30s — get a free API key from
  https://nvd.nist.gov/developers/request-an-api-key and set `NVD_API_KEY`.
- GHSA requires a token at all — without `GITHUB_TOKEN` the source is
  silently disabled (logged once at worker startup).

### Restoring a fresh state

```bash
docker compose -f docker/docker-compose.yml down -v   # removes volumes
make up                                                # full rebuild
```

`down -v` removes `pgdata`, `redisdata`, `trivy_db`, and
`projects_workspace`.

---

## 17. Known Limitations and Future Work

### Limitations

- The four "per-service" FastAPI containers (collector, enrichment,
  priority, exposure) currently only serve `/healthz`. Real work is in
  `libs/common/` and is executed by the single Arq worker. Splitting the
  worker into per-service workers would require minor changes (separate
  Arq queues + per-service `WorkerSettings`).
- There is no auth on the gateway. Anyone with network access can
  register projects and trigger scans. For production add a reverse
  proxy with basic auth or wire a FastAPI `Depends(auth)`.
- The TokenBucket rate-limiter is implemented and tested but not yet
  applied to NVD/GitHub paths — they rely on tenacity backoff only.
- Test-container Postgres / Redis can fail to start on hosts that
  already have a container occupying the Ryuk reaper port (8080). Stop
  conflicting containers or set `TESTCONTAINERS_RYUK_DISABLED=true`.
- Python 3.14 + SQLAlchemy async has occasionally surfaced a
  `MissingGreenlet` race in one cascade-delete integration test. The
  target runtime is Python 3.12 (the Docker image), where it is not
  reproducible.

### Future extensions

- AI-driven *exposure* analysis: feed the project's call graph to the
  model and ask whether the vulnerable code path is reachable.
- Notification service: webhook / Slack on KEV listings affecting a
  registered project.
- Multi-tenant: scope projects and findings by tenant id.
- SBOM ingestion (CycloneDX / SPDX) as an alternative to running Trivy
  against checked-out sources.
- Graph of transitive dependencies + dependency reachability.

---

## 18. Repository Layout

```
.
├── services/
│   ├── api_gateway/app/main.py            # FastAPI app + lifespan
│   ├── api_gateway/app/routers/
│   │   ├── vulnerabilities.py             # list + detail + priority sort
│   │   ├── sync.py                        # POST /v1/sync/osv
│   │   ├── enrich.py                      # POST /v1/enrich/{id}
│   │   ├── score.py                       # POST /v1/score/{id}
│   │   └── projects.py                    # CRUD + findings + scan
│   ├── collector/, enrichment/,
│   ├── priority/, exposure/               # FastAPI /healthz stubs
│   ├── dashboard/app.py                   # Streamlit UI
│   └── worker/main.py                     # Arq WorkerSettings + tasks
├── libs/common/
│   ├── db/{models,session}.py
│   ├── schemas/{osv,nvd,ghsa,kev,exploitdb,trivy,
│   │           vulnerability,project}.py
│   ├── clients/{osv,nvd,ghsa,kev,exploitdb}.py
│   ├── collector/sync.py                  # OSV incremental sync
│   ├── enrichment/{sources,enrich}.py     # registry + core
│   ├── priority/{base,rule,claude,
│   │             registry,service}.py     # ABC + 2 providers
│   ├── exposure/{projects,analyze}.py     # registration + Trivy pipeline
│   ├── trivy/runner.py                    # subprocess wrapper
│   ├── ratelimit.py                       # Redis token-bucket (Lua)
│   ├── app_factory.py                     # FastAPI + structlog + reqid
│   └── config.py                          # pydantic-settings
├── migrations/
│   ├── env.py                             # async Alembic env
│   └── versions/000{1..4}_*.py            # 4 migrations
├── docker/
│   ├── Dockerfile.python                  # base image
│   ├── Dockerfile.exposure                # base + Trivy + git
│   └── docker-compose.yml                 # 10 services
├── docs/
│   ├── architecture.md, hld.md,
│   ├── data_model.md, api.md,
│   ├── deployment.md, extensibility.md,
│   └── e2e_testing.md
├── tests/
│   ├── conftest.py
│   ├── unit/                              # 339 tests
│   ├── integration/                       # testcontainers Postgres/Redis
│   ├── e2e/test_full_pipeline.py          # whole pipeline
│   └── fixtures/                          # OSV, NVD, GHSA, KEV, EDB, Trivy
├── fixtures/
│   └── sample_projects/                   # demo projects for exposure
├── scripts/demo.sh                        # one-shot end-to-end demo
├── alembic.ini
├── Makefile
├── pyproject.toml                         # editable install + dev extras
├── .env.example
├── README.md
└── PROJECT.md                             # this file
```

---

*Generated and verified against the live stack on 2026-05-28.*
