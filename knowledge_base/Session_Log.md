# Session Log

Append-only log of working sessions on the Vulnerability Analyzer Platform.
One entry per significant session; oldest first.

---

## 2026-05-26 — Project bootstrap (Phase 0 + Phase 1)

### What Changed
- Created the monorepo skeleton (`services/*`, `libs/common/`, `migrations/`,
  `docker/`, `tests/`, `fixtures/`, `scripts/`).
- Added `pyproject.toml` with editable install + dev extras.
- Added `docker/Dockerfile.python` (base image) and `docker/docker-compose.yml`
  (10-service topology).
- Added `libs/common/config.py` (pydantic-settings).
- Added `libs/common/app_factory.py` (FastAPI factory with `/healthz`, `/readyz`,
  request-id middleware, structlog).
- Stubbed 5 service `main.py` files (api_gateway, collector, enrichment,
  priority, exposure) — each only exposes health endpoints.
- Bootstrapped Alembic (`alembic.ini`, async `migrations/env.py`).
- Added migration `0001_initial_schema` — tables: `vulnerabilities`,
  `vulnerability_history`, `vulnerability_sources`.
- Added `libs/common/clients/osv.py` (OSV client with stream-zip ingestion).
- Added `libs/common/collector/sync.py` (content-hash-based change
  detection, Redis checkpoint).
- Added `services/worker/main.py` with Arq `WorkerSettings` + cron
  `pull_osv` every 30 minutes.
- Added Streamlit dashboard skeleton (4 pages).
- 133 unit + 16 integration tests passing at end of session.

### Decisions Made
- **Task queue: Arq (rejected Celery).** Reasons: asyncio-first, Redis-native,
  built-in cron, ~one file of boilerplate. Celery's async story is poor and
  it ships with too many features we don't need.
- **Repo layout: monorepo with `libs/common/` shared package.** Reason:
  shared SQLAlchemy models, single Alembic, easier review. Per-service repos
  would have been premature partitioning.
- **Single shared Postgres + single Alembic.** Per-service DBs would have
  blocked the inevitable JOINs the dashboard needs.
- **SCA tool: Trivy.** Rejected Snyk (account requirement) and OWASP
  Dependency-Check (slow + heavy NVD download).
- **Inter-service comms: REST + Arq job enqueue.** Rejected raw Redis pub/sub
  — we get retries, visibility, and dead-letter for free from Arq.
- **OSV ingestion strategy:** download the per-ecosystem `all.zip` archive
  from `osv-vulnerabilities.storage.googleapis.com`, NOT per-vuln REST
  fetches. Reason: each ecosystem ~50 MB, but a single fetch vs 7k REST
  calls is a no-brainer.
- **Content-hash change detection (sha256 of canonicalized JSON).** Stored
  on every `vulnerability_history` row. Re-syncs do not produce duplicate
  history snapshots when the payload is unchanged.

### Knowledge Base Updates
- Bootstrapped this `Session_Log.md`.
- Created `Migrations_Log.md` (revision 0001 recorded).
- Created `Enrichment_Sources.md` (OSV documented).
- Created `Background_Jobs.md` (`pull_osv` documented).
- Created `Configuration.md` (env vars from `.env.example`).

---

## 2026-05-27 — Enrichment + Priority Engine (Phase 2 + Phase 3)

### What Changed
- Added enrichment clients for all four external sources:
  - `libs/common/clients/nvd.py` — NVD CVE 2.0 API.
  - `libs/common/clients/ghsa.py` — GitHub GraphQL Security Advisory DB.
  - `libs/common/clients/kev.py` — CISA KEV (with Redis cache).
  - `libs/common/clients/exploitdb.py` — Exploit-DB CSV dump (with Redis cache).
- Added `libs/common/ratelimit.py` — Redis token bucket with Lua-atomic
  refill (tested via `fakeredis[lua]`).
- Added migration `0002_enrichment_tables` (`cvss_scores`, `kev_flags`).
- Added migration `0003_priority_scores` (composite PK
  `(vuln_id, computed_by)`).
- Added `libs/common/enrichment/` (source registry + `enrich_vulnerability`
  core).
- Added `libs/common/priority/{base,rule,registry}.py` (plugin ABC +
  deterministic rule provider).
- Added `services/worker/main.py:enrich_vuln` and `score_vuln` arq tasks.
- Wired `sync_ecosystem` → enqueue `enrich_vuln(vuln_id)` on every
  insert/update via the `arq_pool` parameter.
- Extended `services/api_gateway/app/routers/vulnerabilities.py` with
  `?order_by=priority` LEFT JOIN and provider switch.
- Dashboard now shows priority column and a "Recompute priority" button.
- Test suite grew to ~270 unit + ~24 integration tests.

### Decisions Made
- **`EnrichmentSource` as a `Protocol`, not an ABC.** Reason: a source
  can live in any package (including future plugins) without subclassing.
  `@runtime_checkable` keeps `isinstance` available for tests.
- **`PriorityScore` PK is `(vuln_id, computed_by)`.** Allows `rule` and
  `ai` scores to be stored side by side. The API picks one via
  `?provider=`. Project-scoped scoring deferred — `project_id` is NOT
  on the schema yet; will revisit only if needed in Phase 4.
- **Rule scoring formula (see `Priority_Engine.md` for the full table):**
  ```
  base       = highest CVSS base_score across V4/V3.1/V3.0/V2 (default 5.0)
  multiplier *= 1.5 if KEV         *= 1.2 if KEV.ransomware_use
              *= 1.2 if exploit>0  *= 1.1 elif has_public_poc
              *= 1.1 if modified_at within 7 days
  score      = clamp(base * multiplier, 0, 10)
  ```
- **GHSA source is opt-in.** Without `GITHUB_TOKEN`, `register_default_sources`
  skips `GhsaSource` with a single warning log line. Rationale: GitHub
  GraphQL requires auth even for public data, and we don't want to fail
  startup on a missing optional integration.
- **KEV + Exploit-DB cache in Redis (24h / 6h TTL respectively).** Raw
  bytes, not parsed Pydantic — keeps the cache layer source-format-agnostic.
- **Idempotent upserts via `postgresql.insert(...).on_conflict_do_update(...)`.**
  Re-running `enrich_vulnerability` for the same vuln is a no-op on
  content, but bumps `fetched_at` so we have visibility into freshness.

### Knowledge Base Updates
- Updated `Migrations_Log.md` (revisions 0002, 0003 recorded).
- Updated `Enrichment_Sources.md` (NVD, GHSA, KEV, Exploit-DB documented).
- Created `Priority_Engine.md` (rule weights, registry contract).
- Updated `Background_Jobs.md` (`enrich_vuln`, `score_vuln`).
- Updated `Configuration.md` (`NVD_API_KEY`, `GITHUB_TOKEN`,
  `PRIORITY_PROVIDER`).

---

## 2026-05-28 — Exposure + AI agent + Docs + E2E + integration bugs (Phase 4–7)

### What Changed
- Added migration `0004_projects_exposure` — tables: `projects`,
  `project_dependencies`, `exposure_findings`.
- Added `libs/common/trivy/runner.py` (async subprocess wrapper).
- Added `libs/common/exposure/` (project registration, clone-or-link,
  `analyze_project`).
- Added `scan_project` and `rescan_all_projects` (daily 02:00 cron) tasks
  in `services/worker/main.py`.
- Added `services/api_gateway/app/routers/projects.py` — full CRUD plus
  findings + scan triggers.
- Added `libs/common/priority/claude.py` — `ClaudePriorityProvider`
  (model `claude-opus-4-7`, prompt caching, tool-use for structured
  output). Lazy-registered: the type lives in the registry but
  instantiation requires `ANTHROPIC_API_KEY`.
- Added `tests/e2e/test_full_pipeline.py` — single test exercising the
  whole pipeline (collect → enrich → score-rule → score-AI → register
  → scan → API) against testcontainers Postgres + Redis.
- Wrote `docs/{architecture,hld,data_model,api,deployment,extensibility,
  e2e_testing}.md`.
- Wrote `PROJECT.md` (single-file end-to-end project doc, includes the
  live-stack verification transcript).
- Wrote `scripts/demo.sh` + `Makefile` targets (`up`, `down`, `test`,
  `test-int`, `lint`, `demo`, `clean`).

### Six integration bugs found during the first `make up`
Fixed in-place; documented in detail in `meetings/2026-05-28.md`. Brief
summary because they're load-bearing for future debugging:

1. **Trivy v0.57.0 doesn't exist on GitHub releases.** Bumped pin to
   `v0.70.0` in `docker/Dockerfile.exposure`.
2. **`alembic.ini` missing from images.** Added
   `COPY --chown=app:app alembic.ini ./alembic.ini` to both
   `Dockerfile.python` and `Dockerfile.exposure`.
3. **Worker startup silently dropped the Arq pool.** `startup()` did
   `ctx["redis"] = Redis.from_url(...)` which overwrote arq's
   `ArqRedis`; downstream tasks read `ctx["_redis"]` and got `None`,
   so every `enqueue_job` no-op'd. Fix: preserve arq's pool into
   `ctx["_redis"]` BEFORE replacing `ctx["redis"]`. Cost ~3 hours.
4. **`/workspace` permission denied** for non-root user (UID 1000).
   Added `RUN mkdir -p /workspace && chown app:app /workspace` to
   `Dockerfile.python`, plus mounted `projects_workspace` volume into
   the worker service.
5. **`scan_project` failed with `trivy: not found`.** Worker was built
   from `Dockerfile.python` (no Trivy). Switched the worker service in
   compose to build from `Dockerfile.exposure`.
6. **`clone_or_link_project` `FileExistsError` when
   `location == workspace_path`.** Added a resolved-path equality
   check; identical paths → no-op.

### Final polish
- Added `ProjectRead.{dependency_count, finding_count, scan_status}`
  (`not_scanned` / `no_manifests` / `clean` / `vulnerable`). Dashboard
  shows status label per project + a warning banner when any project
  has `no_manifests`.
- Removed all emojis from the Streamlit dashboard (style preference).
- Translated entire codebase + docs + dashboard strings to English
  (`grep -rln '[а-яА-Я]'` → empty across `libs/`, `services/`, `tests/`,
  `migrations/`, `docs/`).
- Ran `pytest tests/unit -q` ×3 consecutive runs → 339 passed each.
- `ruff check .` → clean.

### Decisions Made
- **Exposure-related ORM kept in `libs/common/db/models.py`** alongside
  the rest. Considered splitting into a separate package; rejected for
  consistency with the migration-numbering scheme (`0004` continues the
  series).
- **Stub-vulnerability creation in `analyze_project`.** When Trivy
  reports a `VulnerabilityID` we've never seen in OSV, we INSERT a stub
  row into `vulnerabilities` with `raw={...Trivy payload..., source:
  "trivy"}` so the FK on `exposure_findings.vuln_id` holds. The next
  enrichment cycle backfills the proper OSV/NVD/GHSA data.
- **Worker image switched to `Dockerfile.exposure`.** Means the worker
  image is ~50 MB heavier (Trivy binary), but the alternative — splitting
  scan_project into a separate exposure-worker — was over-engineering
  for a course MVP.
- **`scan_status` field on `ProjectRead`** is computed at read time via
  two count queries, not denormalized onto the `projects` table. Reason:
  cheap (~1 ms each on indexed FK), and avoids a denormalization-drift
  bug.
- **Claude prompt is cached via `cache_control: ephemeral` on the system
  message.** Tool-use forces structured output (single tool
  `submit_score`); the model cannot return free text. Out-of-range scores
  are clamped to `[0, 10]` with `factors["clamped"] = True` recorded.
- **`/work-meeting` skill installed at the project level** in
  `.claude/commands/work-meeting.md` and at the user level in
  `~/.claude/commands/work-meeting.md`. Same file content; project copy
  is committed so the grader sees it. (See `Tooling_and_Skills.md`.)

### Knowledge Base Updates
- Updated `Migrations_Log.md` (revision 0004 recorded).
- Created `Exposure_Trivy.md` (Trivy version pin, scan_status semantics,
  no-lockfile UX gap).
- Updated `Priority_Engine.md` (Claude provider documented).
- Updated `Configuration.md` (`ANTHROPIC_API_KEY`, `TRIVY_CACHE_DIR`,
  `PROJECTS_WORKSPACE`).
- Created `Tooling_and_Skills.md` (`/work-meeting` slash command).
- Updated `INDEX.md` Reference section with all new KB files.
