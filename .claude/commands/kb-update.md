---
name: kb-update
description: Update knowledge base files to reflect recent code changes and decisions made in this session — vulnerability analyzer specifics (services, libs/common, migrations, enrichment sources, priority engine, Claude provider, Trivy exposure)
user_invocable: true
---

# Knowledge Base Update — Vulnerability Analyzer Platform

You have full context of this conversation. Use it to update the knowledge base so future sessions inherit what was decided here.

## Steps

1. **Identify what changed.** Run `git diff HEAD` and `git diff --cached` to see uncommitted changes. Cross-reference with what was discussed and decided in this conversation — you have that context.

2. **Read the current `./knowledge_base/INDEX.md`.** Understand the existing structure before adding to it.

3. **Classify the change by subsystem.** This project has distinct concerns — route the update accordingly:

   | Subsystem | Trigger | Typical KB landing place |
   |---|---|---|
   | **DB schema** | New/changed Alembic migration in `migrations/`, model edits in `libs/common/db/` | `Data_Model.md` + cross-link from `Migrations_Log.md` |
   | **API surface** | Route added/changed in `services/api_gateway/`, schema changes in `libs/common/schemas/` | `API_Contracts.md`, mention breaking changes loudly |
   | **Enrichment source** | New `EnrichmentSource` plugin or external-client tweaks (OSV / NVD / GHSA / CISA KEV / Exploit-DB) | `Enrichment_Sources.md` — note rate limits, auth, content-hash strategy |
   | **Priority engine** | Rule weights, formula tuning, new `PriorityProvider` (e.g. Claude prompt revision) | `Priority_Engine.md` — record weights, prompt revisions, AI provider version (`claude-opus-4-7`) |
   | **Exposure / Trivy** | Trivy CLI flag changes, scan flow, project ingestion | `Exposure_Trivy.md` |
   | **Worker / cron** | Arq job edits, schedule changes (`pull_osv` interval, `rescan_all_projects` cadence) | `Background_Jobs.md` |
   | **Service topology** | New service added, service split, container changes in `docker/` | Update `INDEX.md` File Map + `System_Architecture.md` |
   | **Configuration** | New env var, `.env.example` change, secrets handling | `Configuration.md` |
   | **Testing** | New testcontainers setup, fixture additions, demo-script change | `Testing_Strategy.md` |

   If a category has no existing `.md` file yet, create one (see step 5).

4. **Update existing docs.** For each affected KB file:
   - Read it first.
   - Update only the now-outdated sections.
   - Preserve `[[wiki-link]]` syntax and structure.
   - For deltas (e.g. priority weight changes, prompt revisions, schema migrations), prefer **a dated entry** over silently overwriting — it preserves the evolution trail.

5. **Create new docs if needed.** If a new subsystem, source, provider, or major concept was introduced that doesn't fit any existing file:
   - Create a new `.md` in `./knowledge_base/`.
   - Add it to `INDEX.md` under the appropriate section (Core Documentation vs Reference).
   - If it documents a pluggable extension point (enrichment source, priority provider, exposure backend), explicitly note the registry / plugin contract it implements.

6. **Update `INDEX.md`.**
   - **File Map:** if files in `services/`, `libs/common/`, `migrations/`, `docker/`, `tests/`, or `scripts/` were added, renamed, or removed — update the table.
   - **Reference section:** add one-line description per new KB note.
   - **Quick Reference:** if a new `make` target, env var, or external API was introduced, update it.

7. **Append to `./knowledge_base/Session_Log.md`** (create file if missing). Entry format:

   ```markdown
   ## YYYY-MM-DD — Brief title

   ### What Changed
   - Code/config changes (files, services, migrations affected)

   ### Decisions Made
   - Why (the trade-off, the constraint, the rationale from this conversation)
   - For priority-engine or AI-prompt changes: record the **before → after** behavior and any measured impact

   ### Knowledge Base Updates
   - Which `.md` files were touched and what sections changed
   - Any new files created
   ```

## Project-Specific Rules
- **Migrations are immutable history.** When a new Alembic migration is added, record it in `Migrations_Log.md` (revision id, parent, intent, columns/indexes added). Never edit an existing migration entry retroactively — append a follow-up if it was reverted.
- **AI-provider state is load-bearing.** Any change to the Claude provider (`libs/common/priority/` or wherever the prompt lives) must record: model id (`claude-opus-4-7`), system prompt revision, output schema expectation, cost/token implications if known.
- **External-source contracts decay fast.** When you touch an OSV/NVD/GHSA/CISA/Exploit-DB client, note: API version pinned, rate limit observed, auth header (env var name), and the content-hash field used for change detection.
- **Stub services vs real logic.** The per-service FastAPI containers (collector / enrichment / priority / exposure) are intentionally `/healthz`-only stubs — actual work runs in the Arq worker via `libs/common/`. If a change adds real logic into a service container instead of `libs/common/`, flag it loudly in the KB note as a topology departure.
- **Env vars are public contracts.** Any change to `.env.example` keys must be reflected in `Configuration.md` with: name, purpose, required vs optional, default, security sensitivity (secret / non-secret).

## Rules
- Never edit `CLAUDE.md`.
- Authoritative architectural docs live in `../docs/` (referenced from `INDEX.md` via `@-`links). The knowledge base **layers on top** — record deltas, decisions, and session history, don't duplicate `../docs/` content.
- Use `[[wiki-links]]` for cross-references between KB notes.
- Keep descriptions concise — document *what changed* and *why*, not every line of code.
- If nothing meaningful changed in this session, say so explicitly and skip the update.
