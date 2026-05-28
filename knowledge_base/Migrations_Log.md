# Migrations Log

Append-only history of Alembic migrations. **Never edit an existing
entry retroactively** — if a migration is reverted, add a follow-up
entry that describes the revert. Schema details that change between
revisions are owned by [[Data_Model.md]] in `../docs/data_model.md`;
this log is for the *evolution* trail.

| Revision | Parent | Date | Author | Intent |
|---|---|---|---|---|
| `0001_initial` | — | 2026-05-26 | Artemiy | Vulnerability core: `vulnerabilities`, `vulnerability_history`, `vulnerability_sources` |
| `0002_enrichment_tables` | `0001_initial` | 2026-05-27 | Artemiy | Typed promotion tables `cvss_scores`, `kev_flags` |
| `0003_priority_scores` | `0002_enrichment_tables` | 2026-05-27 | Artemiy | Computed-priority table with `(vuln_id, computed_by)` composite PK |
| `0004_projects_exposure` | `0003_priority_scores` | 2026-05-28 | Artemiy | Projects + dependencies + exposure findings |

---

## `0001_initial` (2026-05-26)

**Tables created:**
- `vulnerabilities` — PK `id` (OSV id, `VARCHAR(64)`).
  Indexed: `modified_at` (for incremental sync windows).
  `raw JSONB` carries the last OSV payload.
- `vulnerability_history` — PK `id BIGSERIAL`, FK `vuln_id ON DELETE
  CASCADE`. Append-only. Indexes: `vuln_id`, `content_hash`.
- `vulnerability_sources` — composite PK `(vuln_id, source)`, FK
  with CASCADE.

**Reasoning:**
- Append-only `vulnerability_history` is the foundation of audit and
  change-detection. `content_hash` (sha256 of canonicalized JSON) makes
  re-syncs idempotent: identical payloads do not create new snapshots.
- JSONB everywhere for raw payloads — schema-on-read for the parts of
  OSV / NVD / GHSA payloads we don't promote to typed columns.

---

## `0002_enrichment_tables` (2026-05-27)

**Tables created:**
- `cvss_scores` — composite PK `(vuln_id, version)`. Columns: `vector`,
  `base_score` (indexed for sort/filter), `base_severity`,
  `exploitability_score`, `impact_score`, `source`, `fetched_at`.
- `kev_flags` — PK `vuln_id` (single flag per vuln). Columns:
  `date_added`, `due_date`, `vendor_project`, `product`,
  `vulnerability_name`, `ransomware_use BOOLEAN DEFAULT FALSE`,
  `notes`, `fetched_at`.

**Reasoning:**
- CVSS lives in `vulnerability_sources.raw` (per source) but is the
  single most-queried piece of data. Promoting `(version, base_score,
  vector, severity)` to typed columns lets the gateway sort and filter
  efficiently. Composite PK `(vuln_id, version)` keeps history for
  multiple CVSS versions (V3.1 + V2 both exist for many CVEs).
- KEV is binary (present/absent). PK = `vuln_id` reflects that.

---

## `0003_priority_scores` (2026-05-27)

**Tables created:**
- `priority_scores` — composite PK `(vuln_id, computed_by)`. Columns:
  `score FLOAT` (indexed), `factors JSONB DEFAULT '{}'`, `reasoning
  TEXT`, `computed_at`.

**Reasoning:**
- `computed_by` is the provider name: `"rule"` for the deterministic
  scorer, `"ai"` for `ClaudePriorityProvider`. Storing both rows next
  to each other lets the API surface a per-provider view without a
  second query.
- `factors` is open-ended on purpose; the rule provider stores the
  multipliers it applied (`base_cvss`, `kev_known_exploited`,
  `multiplier`, `clamped`, ...) and the AI provider stores its own
  set, including `raw_score` if it clamped.

---

## `0004_projects_exposure` (2026-05-28)

**Tables created:**
- `projects` — PK `id BIGSERIAL`. UNIQUE `name`. Columns:
  `source_type` ∈ `{local, git}`, `location`, `workspace_path`,
  `created_at`, `last_scanned_at`.
- `project_dependencies` — PK `id BIGSERIAL`. FK `project_id ON DELETE
  CASCADE`. Composite UNIQUE `(project_id, ecosystem, package,
  version, manifest_path)`.
- `exposure_findings` — PK `id BIGSERIAL`. FK `project_id ON DELETE
  CASCADE`, FK `vuln_id ON DELETE CASCADE`, FK `dependency_id ON
  DELETE SET NULL` (nullable). UNIQUE `(project_id, vuln_id,
  dependency_id)`. Columns: `status` ∈ `{open, fixed, suppressed}`,
  `detected_at`, `resolved_at`.

**Reasoning:**
- `dependency_id` uses `SET NULL` instead of `CASCADE` so that a
  finding outlives the deletion of its dependency row (which can
  happen during a partial re-scan).
- The composite UNIQUE on `exposure_findings` accepts duplicate
  `dependency_id IS NULL` rows by Postgres default. Not adding a
  partial unique index with `COALESCE` because the duplicate case
  is acceptable for the MVP — every finding we produce has a
  `dependency_id`.

---

## Conventions

- **Revisions are immutable.** If a migration is reverted, write a new
  revision (e.g. `0005_revert_0004_*`) and log it here. Never edit
  the original migration file.
- **Each new revision must be listed in the table at the top** + have
  its own section describing tables created/altered, reasoning, and
  any non-obvious choices.
- **DDL goes in `migrations/versions/<rev>.py`.** This file documents
  only the *story*, not the SQL.
