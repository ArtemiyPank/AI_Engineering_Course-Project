# Data Model

PostgreSQL 16, SQLAlchemy 2 (async, asyncpg). All DDL is described via Alembic
migrations (`migrations/versions/0001…0004`). ORM classes live in
`libs/common/db/models.py`.

The database has 9 tables: 6 for the vulnerability core (vulnerabilities,
vulnerability_history, vulnerability_sources, cvss_scores, kev_flags,
priority_scores) and 3 for projects and exposure (projects,
project_dependencies, exposure_findings).

## ER diagram

```mermaid
erDiagram
    vulnerabilities ||--o{ vulnerability_history : "history"
    vulnerabilities ||--o{ vulnerability_sources : "sources"
    vulnerabilities ||--o{ cvss_scores : "scores"
    vulnerabilities ||--o| kev_flags : "kev (0..1)"
    vulnerabilities ||--o{ priority_scores : "priority (rule + ai)"
    vulnerabilities ||--o{ exposure_findings : "findings"
    projects ||--o{ project_dependencies : "deps"
    projects ||--o{ exposure_findings : "findings"
    project_dependencies ||--o{ exposure_findings : "matched (nullable)"

    vulnerabilities {
        string id PK
        string[] aliases
        text summary
        text details
        string severity_raw
        timestamptz published_at
        timestamptz modified_at "idx"
        timestamptz first_seen_at
        timestamptz last_seen_at
        timestamptz priority_bump_until
        jsonb raw
    }
    vulnerability_history {
        bigint id PK
        string vuln_id FK "idx, ON DELETE CASCADE"
        jsonb snapshot
        string content_hash "idx"
        timestamptz observed_at
    }
    vulnerability_sources {
        string vuln_id PK "FK, ON DELETE CASCADE"
        string source PK "osv|nvd|ghsa|kev|exploitdb"
        jsonb raw
        timestamptz fetched_at
    }
    cvss_scores {
        string vuln_id PK "FK"
        string version PK "2.0|3.0|3.1|4.0"
        string vector
        float base_score "idx"
        string base_severity "NONE..CRITICAL"
        float exploitability_score
        float impact_score
        string source "nvd|ghsa|osv"
        timestamptz fetched_at
    }
    kev_flags {
        string vuln_id PK "FK"
        date date_added
        date due_date
        string vendor_project
        string product
        string vulnerability_name
        bool ransomware_use
        text notes
        timestamptz fetched_at
    }
    priority_scores {
        string vuln_id PK "FK"
        string computed_by PK "rule|ai"
        float score "idx"
        jsonb factors
        text reasoning
        timestamptz computed_at
    }
    projects {
        bigint id PK
        string name UK
        string source_type "local|git"
        text location
        text workspace_path
        timestamptz created_at
        timestamptz last_scanned_at
    }
    project_dependencies {
        bigint id PK
        bigint project_id FK "idx, ON DELETE CASCADE"
        string ecosystem
        string package
        string version
        text manifest_path
        timestamptz detected_at
    }
    exposure_findings {
        bigint id PK
        bigint project_id FK "idx, ON DELETE CASCADE"
        string vuln_id FK "idx, ON DELETE CASCADE"
        bigint dependency_id FK "ON DELETE SET NULL"
        string status "open|fixed|suppressed"
        timestamptz detected_at
        timestamptz resolved_at
    }
```

## Tables

### `vulnerabilities`
The current (last-known) vulnerability payload.

| Column                | Type           | Description                                                              |
|-----------------------|----------------|--------------------------------------------------------------------------|
| `id`                  | `VARCHAR(64)`  | PK. OSV-compatible identifier (`GHSA-…`, `CVE-…`, `PYSEC-…`).            |
| `aliases`             | `TEXT[]`       | Alternative ids (CVE↔GHSA mapping).                                      |
| `summary`             | `TEXT`         | Short description.                                                       |
| `details`             | `TEXT`         | Full description.                                                        |
| `severity_raw`        | `VARCHAR(255)` | CVSS vector as-is (normalized into `cvss_scores`).                       |
| `published_at`        | `TIMESTAMPTZ`  | When the source published it.                                            |
| `modified_at`         | `TIMESTAMPTZ`  | When it was last changed. **Index** — used by incremental sync.          |
| `first_seen_at`       | `TIMESTAMPTZ`  | When the platform first saw the record (`server_default=now()`).         |
| `last_seen_at`        | `TIMESTAMPTZ`  | When it was last "touched" during sync.                                  |
| `priority_bump_until` | `TIMESTAMPTZ`  | Reserved: temporary priority boost (e.g. after an exploit).              |
| `raw`                 | `JSONB`        | Raw OSV payload.                                                         |

### `vulnerability_history` (append-only)
A snapshot of the payload at the moment of a change. Stored **forever** — this
is the foundation of audit and change-history reporting.

| Column         | Type           | Description                                                       |
|----------------|----------------|-------------------------------------------------------------------|
| `id`           | `BIGSERIAL`    | PK (autoincrement).                                               |
| `vuln_id`      | `VARCHAR(64)`  | FK to `vulnerabilities.id`, `ON DELETE CASCADE`, **index**.       |
| `snapshot`     | `JSONB`        | Canonicalized payload.                                            |
| `content_hash` | `VARCHAR(64)`  | SHA-256 hex of the canonicalized JSON. **Index** — deduplication. |
| `observed_at`  | `TIMESTAMPTZ`  | When the snapshot was recorded.                                   |

### `vulnerability_sources`
The raw payload from a specific enrichment source.

| Column       | Type           | Description                                                               |
|--------------|----------------|---------------------------------------------------------------------------|
| `vuln_id`    | `VARCHAR(64)`  | PK (part of composite), FK, `ON DELETE CASCADE`.                          |
| `source`     | `VARCHAR(32)`  | PK (part of composite). Allowed: `osv`, `nvd`, `ghsa`, `kev`, `exploitdb`. |
| `raw`        | `JSONB`        | Payload in the source's format.                                           |
| `fetched_at` | `TIMESTAMPTZ`  | Fetch time.                                                               |

### `cvss_scores`
Typed CVSS scoring, promoted from JSONB by the enrichment service.

| Column                 | Type           | Description                                              |
|------------------------|----------------|----------------------------------------------------------|
| `vuln_id`              | `VARCHAR(64)`  | PK (composite), FK.                                      |
| `version`              | `VARCHAR(8)`   | PK (composite). Allowed: `2.0`, `3.0`, `3.1`, `4.0`.     |
| `vector`               | `VARCHAR(255)` | CVSS vector.                                             |
| `base_score`           | `FLOAT`        | **Index** — filtering/sorting top-N.                     |
| `base_severity`        | `VARCHAR(16)`  | `NONE` / `LOW` / `MEDIUM` / `HIGH` / `CRITICAL`.         |
| `exploitability_score` | `FLOAT`        | Optional.                                                |
| `impact_score`         | `FLOAT`        | Optional.                                                |
| `source`               | `VARCHAR(32)`  | `nvd` / `ghsa` / `osv`.                                  |
| `fetched_at`           | `TIMESTAMPTZ`  |                                                          |

### `kev_flags`
Indicates presence in CISA Known Exploited Vulnerabilities (1:1 with a vulnerability).

| Column               | Type           | Description                                        |
|----------------------|----------------|----------------------------------------------------|
| `vuln_id`            | `VARCHAR(64)`  | PK, FK, `ON DELETE CASCADE`.                       |
| `date_added`         | `DATE`         | When CISA added it to KEV.                         |
| `due_date`           | `DATE`         | Remediation deadline for federal agencies (optional). |
| `vendor_project`     | `VARCHAR(128)` |                                                    |
| `product`            | `VARCHAR(128)` |                                                    |
| `vulnerability_name` | `VARCHAR(255)` |                                                    |
| `ransomware_use`     | `BOOLEAN`      | `server_default false`.                            |
| `notes`              | `TEXT`         |                                                    |
| `fetched_at`         | `TIMESTAMPTZ`  |                                                    |

### `priority_scores`
The computed priority. The composite PK `(vuln_id, computed_by)` allows
rule-based and AI-based scores to be stored side by side.

| Column        | Type           | Description                                          |
|---------------|----------------|------------------------------------------------------|
| `vuln_id`     | `VARCHAR(64)`  | PK (composite), FK.                                  |
| `computed_by` | `VARCHAR(16)`  | PK (composite). `rule` / `ai`.                       |
| `score`       | `FLOAT`        | 0..10. **Index** — sorting top-N.                    |
| `factors`     | `JSONB`        | Structured factors (`server_default '{}'`).          |
| `reasoning`   | `TEXT`         | Human-readable explanation (important for AI).       |
| `computed_at` | `TIMESTAMPTZ`  |                                                      |

### `projects`
A project registered by the user.

| Column             | Type           | Description                                                       |
|--------------------|----------------|-------------------------------------------------------------------|
| `id`               | `BIGSERIAL`    | PK.                                                               |
| `name`             | `VARCHAR(255)` | **UNIQUE**. Used as the workspace directory name.                 |
| `source_type`      | `VARCHAR(16)`  | `local` / `git`.                                                  |
| `location`         | `TEXT`         | Path (for `local`) or clonable URL (for `git`).                   |
| `workspace_path`   | `TEXT`         | Where the project is mounted/cloned. Populated by the worker.     |
| `created_at`       | `TIMESTAMPTZ`  |                                                                   |
| `last_scanned_at`  | `TIMESTAMPTZ`  | Time of the last successful scan.                                 |

### `project_dependencies`
Detected project dependencies (a purl-like triple).

| Column          | Type           | Description                                                            |
|-----------------|----------------|------------------------------------------------------------------------|
| `id`            | `BIGSERIAL`    | PK.                                                                    |
| `project_id`    | `BIGINT`       | FK, **index**, `ON DELETE CASCADE`.                                    |
| `ecosystem`     | `VARCHAR(32)`  | `PyPI` / `npm` / `Go` / `Maven` / …                                    |
| `package`       | `VARCHAR(255)` |                                                                        |
| `version`       | `VARCHAR(64)`  |                                                                        |
| `manifest_path` | `TEXT`         | Path to the manifest relative to the project (`requirements.txt`, `package.json`). |
| `detected_at`   | `TIMESTAMPTZ`  |                                                                        |

**UNIQUE** `(project_id, ecosystem, package, version, manifest_path)`
(`uq_project_dependency_identity`) — one dependency inside a single manifest
must not be duplicated.

### `exposure_findings`
Intersection of a project dependency with a known vulnerability.

| Column          | Type           | Description                                                                                |
|-----------------|----------------|--------------------------------------------------------------------------------------------|
| `id`            | `BIGSERIAL`    | PK.                                                                                        |
| `project_id`    | `BIGINT`       | FK, **index**, `ON DELETE CASCADE`.                                                        |
| `vuln_id`       | `VARCHAR(64)`  | FK, **index**, `ON DELETE CASCADE`.                                                        |
| `dependency_id` | `BIGINT`       | FK to `project_dependencies.id`, **`ON DELETE SET NULL`** — finding outlives a deleted dependency. |
| `status`        | `VARCHAR(16)`  | `open` / `fixed` / `suppressed`. `server_default 'open'`.                                  |
| `detected_at`   | `TIMESTAMPTZ`  |                                                                                            |
| `resolved_at`   | `TIMESTAMPTZ`  | When the finding was closed (status changed to `fixed`).                                   |

**UNIQUE** `(project_id, vuln_id, dependency_id)` (`uq_exposure_finding_identity`).
NULL values of `dependency_id` may allow duplicates — an acceptable compromise
for simplicity; if needed, a partial unique index with `COALESCE` can be added.

## Enum fields

Enum-like fields are stored as `VARCHAR` (without a CHECK constraint) but
have a clearly bounded set of values. The list below is for reference and
for Pydantic schema validation.

| Field                             | Allowed values                                  |
|-----------------------------------|-------------------------------------------------|
| `vulnerability_sources.source`    | `osv`, `nvd`, `ghsa`, `kev`, `exploitdb`        |
| `cvss_scores.version`             | `2.0`, `3.0`, `3.1`, `4.0`                      |
| `cvss_scores.base_severity`       | `NONE`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`     |
| `cvss_scores.source`              | `nvd`, `ghsa`, `osv`                            |
| `priority_scores.computed_by`     | `rule`, `ai`                                    |
| `projects.source_type`            | `local`, `git`                                  |
| `exposure_findings.status`        | `open`, `fixed`, `suppressed`                   |

## Indexes and UNIQUE constraints (summary)

| Table                  | Index / Constraint                                                                                |
|------------------------|---------------------------------------------------------------------------------------------------|
| `vulnerabilities`      | `ix_vulnerabilities_modified_at` (for incremental sync).                                          |
| `vulnerability_history`| `ix_vulnerability_history_vuln_id`, `ix_vulnerability_history_content_hash` (dedup).              |
| `vulnerability_sources`| Composite PK `(vuln_id, source)`.                                                                 |
| `cvss_scores`          | Composite PK `(vuln_id, version)`; `ix_cvss_scores_base_score`.                                   |
| `kev_flags`            | PK = `vuln_id`.                                                                                   |
| `priority_scores`      | Composite PK `(vuln_id, computed_by)`; `ix_priority_scores_score`.                                |
| `projects`             | `uq_projects_name`.                                                                               |
| `project_dependencies` | `uq_project_dependency_identity`; `ix_project_dependencies_project_id`.                           |
| `exposure_findings`    | `uq_exposure_finding_identity`; `ix_exposure_findings_project_id`, `ix_exposure_findings_vuln_id`.|

## Append-only `vulnerability_history` — why?

* **Audit.** At any point in time we can show exactly how the vulnerability
  payload looked at `observed_at`. This is critical for compliance and
  regression analysis ("when did the CVSS vector for this CVE change").
* **Idempotent sync.** OSV returns the same data on every sync. We compute
  SHA-256 of the canonicalized JSON; if the latest history snapshot has the
  same `content_hash`, this is just a touch (`last_seen_at = now()`), not an
  update. No duplicates and no phantom "changes".
* **Decoupling from the third-party source.** If OSV retracts a record
  tomorrow, we still have every payload we have ever seen stored locally.
