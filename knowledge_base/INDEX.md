# Knowledge Base Index

## Quick Reference
- **Stack up:** `make up` → API <http://localhost:8000/docs>, Dashboard <http://localhost:8501>
- **Stack down:** `make down`
- **Tests (unit + fast integration):** `make test`
- **Integration tests (docker required):** `make test-int`
- **Lint:** `make lint` (ruff)
- **Demo script:** `make demo` → `bash scripts/demo.sh`
- **Migrations:** `alembic upgrade head` (config: `alembic.ini`, migrations in `migrations/`)
- **AI provider:** Anthropic Claude, model `claude-opus-4-7` (requires `ANTHROPIC_API_KEY` in `.env`)
- **External APIs:** OSV.dev, NVD (CVSS), GitHub Advisory DB (GHSA), CISA KEV, Exploit-DB

## Core Documentation
The authoritative architectural docs live in `../docs/`. Read these before any work:

@../docs/architecture.md
@../docs/hld.md
@../docs/data_model.md
@../docs/api.md
@../docs/extensibility.md
@../docs/deployment.md
@../docs/e2e_testing.md

For the full project overview, see `../PROJECT.md` and `../README.md`.

## Reference (read on demand)
_New knowledge-base notes accumulate here as work progresses. Add one-line description per entry._

- [Session_Log](Session_Log.md) — append-only log of working sessions; what changed, why, which KB files were touched.
- [Migrations_Log](Migrations_Log.md) — immutable history of Alembic revisions with intent and reasoning per revision.
- [Enrichment_Sources](Enrichment_Sources.md) — operational facts (auth, rate limits, cache) for OSV / NVD / GHSA / CISA KEV / Exploit-DB clients.
- [Priority_Engine](Priority_Engine.md) — rule weights (append-only history), Claude prompt revision state, provider registry contract.
- [Exposure_Trivy](Exposure_Trivy.md) — Trivy version pin, scan flow, `scan_status` semantics, lockfile-requirement UX gap.
- [Background_Jobs](Background_Jobs.md) — Arq tasks, cron schedule, event chain, the `ctx["_redis"]` arq-pool gotcha.
- [Configuration](Configuration.md) — every env var with required/default/sensitivity columns.
- [Tooling_and_Skills](Tooling_and_Skills.md) — `/work-meeting`, `/kb-update`, test/lint/Makefile conventions.

## File Map
| Path | Role |
|------|------|
| `services/api_gateway/` | FastAPI gateway — only external entry point; OpenAPI + `/healthz` |
| `services/collector/` | Collector microservice stub (`/healthz`); real work in `libs/common/` |
| `services/enrichment/` | Enrichment microservice stub |
| `services/priority/` | Priority microservice stub |
| `services/exposure/` | Exposure (Trivy) microservice stub |
| `services/dashboard/` | Streamlit dashboard |
| `services/worker/` | Arq worker — runs cron jobs (`pull_osv` every 30 min, `rescan_all_projects` daily) |
| `libs/common/` | Shared business logic: DB models, schemas, source clients, enrichment, priority (rule + Claude), exposure, Trivy wrapper |
| `migrations/` | Alembic migrations (0001..0004) |
| `docker/` | `Dockerfile.python`, `Dockerfile.exposure` (Trivy), `docker-compose.yml` |
| `docs/` | Architectural documentation (source of truth — see Core Documentation above) |
| `tests/` | pytest: unit + integration (testcontainers) |
| `fixtures/` | Sample projects for the exposure demo |
| `scripts/demo.sh` | End-to-end demo runner |
| `PROJECT.md` | Full project documentation (single-file mirror of architecture + design) |
| `Makefile` | Common dev commands (see Quick Reference) |
| `pyproject.toml` | Python package metadata + ruff/pytest config |
| `alembic.ini` | Alembic config |
| `.env.example` | Template for `.env` (required keys: `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`, optional `NVD_API_KEY`) |

## Maintenance Rules
- When you create a new `.md` file in `knowledge_base/`, add it to the appropriate section above with a one-line description.
- When you add or rename source files / services / migrations, update the File Map.
- When architectural docs in `../docs/` change in a way that affects the workflow, refresh the Core Documentation list.
- You may freely edit this file. Never edit `CLAUDE.md`.
