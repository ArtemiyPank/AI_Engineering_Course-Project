# High-Level Design

This document describes the business goals of the Vulnerability Analyzer
Platform, the main architectural decisions with their rationale, key scenarios
as sequence diagrams, and the directions for future development.

## 1. Business goals and use cases

### 1.1 Continuous Vulnerability Intake

The platform must continuously maintain an up-to-date catalog of
vulnerabilities for the supported OSV ecosystems (PyPI, npm, Go, …). Every
30 minutes the worker synchronizes data, deduplicates payloads by SHA-256,
and stores an append-only history snapshot on every change.

### 1.2 Project Exposure Check

The user registers their project (a local directory or git repository), the
platform clones/links it, and via Trivy correlates the dependencies against
vulnerabilities in the catalog. The result is a list of `exposure_findings`
referencing a specific package/version and vulnerability.

### 1.3 Prioritized Backlog

Not all vulnerabilities are equally urgent. The platform computes a 0..10
priority score taking CVSS, KEV, public exploits/PoC, and recency into
account, and returns the list sorted by priority (NULLS LAST for unscored
items). Both the UI and the API support sorting by `priority` and switching
between providers.

### 1.4 AI-Assisted Scoring

In addition to the deterministic `RulePriorityProvider`, the platform
includes `ClaudePriorityProvider` — an LLM agent based on Anthropic Claude.
It uses prompt caching and tool_use for structured output. Both scores
live side by side (`(vuln_id, computed_by)` — a composite PK in
`priority_scores`) — the user sees both the rule-based and AI-based
estimates and can compare them.

### 1.5 Audit History

Every change to a vulnerability payload is recorded in
`vulnerability_history` (append-only). This makes it possible to answer
questions like "what changed in this CVE over the last month" — for
compliance, audit, and regression analysis of changes.

## 2. Architectural decisions and trade-offs

| Decision                                                | Alternative                                       | Why chosen                                                                                                                                    |
|---------------------------------------------------------|---------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------|
| One shared Arq worker instead of separate consumers     | One worker per task class (sync/enrich/score/…)   | Simple deployment + shared client lifespan (NVD/GHSA/Redis). At higher load it is easy to move a task into a separate `WorkerSettings`.        |
| Stub services collector/enrichment/priority/exposure    | Real FastAPI services with duplicated code        | Business logic lives in `libs/common/` and is used by both api_gateway and worker. Stubs reserve names/ports for a future physical split.     |
| SQLAlchemy 2 async (`asyncpg`) + Alembic                | sync SQLAlchemy + FastAPI threadpool              | FastAPI and Arq are both async; an async driver removes worker blocking.                                                                       |
| Trivy CLI instead of a homegrown SCA                    | Custom OSV range matcher                          | Trivy is mature, supports dozens of ecosystems, and produces JSON output. A homegrown solution would require maintaining manifest parsing.    |
| Arq-pool in `app.state` with a degraded mode without Redis | Hard failure of the API without Redis           | `/healthz` and read endpoints do not depend on the queue. If Redis is unreachable, sync/enrich/score/scan return 503 honestly; the rest works.|
| `priority_scores.computed_by` as part of the PK         | A separate row with FK to `priority_provider`     | Simplicity: rule and AI scores are stored next to each other and selected in one query. The provider registry lives in code, not in the DB.    |
| Append-only `vulnerability_history` with `content_hash` | UPDATE-in-place + revision number                 | Deduplication by SHA-256 of canonicalized JSON: the same payload does not create duplicates. History is immutable — suitable for audit.        |
| `ClaudePriorityProvider` via tool_use                   | Parsing JSON from a free-text response            | Anthropic validates the structure against the tool JSON schema, no regex parsing needed. Prompt caching on the system prompt cuts cost.        |
| `EnrichmentSource` as a `Protocol`, not an ABC          | Abstract base class                                | A protocol does not require a shared parent — a source can live in any subfolder/plugin. `runtime_checkable` keeps `isinstance` available.    |
| Git shallow clone (`--depth 1`)                         | Full clone                                         | Trivy does not need history; saving time and disk space is critical for CI/worker.                                                            |
| `subprocess_exec` (argv array), not `shell=True`        | Concatenation into a shell string                  | URLs/paths come from the user — `shell=True` would open the door to injections.                                                               |

## 3. Sequence diagrams

### 3.1 A new vulnerability appears in OSV → enrich → score → exposure recheck

```
cron@worker      OSVClient        Postgres         arq queue       Worker          NVD/GHSA/KEV    Postgres
     │               │               │                │              │                  │             │
  pull_osv ──────────►              │                │              │                  │             │
     │  iter_vulns ◄────────────────│                │              │                  │             │
     │               │   UPSERT vulnerabilities     │              │                  │             │
     │  ─────────────────────────────►              │              │                  │             │
     │               │   INSERT vulnerability_history (new hash)   │                  │             │
     │  ─────────────────────────────►              │              │                  │             │
     │   enqueue enrich_vuln(id) ──────────────────►│              │                  │             │
     │                                              │   start ────►│                  │             │
     │                                              │              │ fetch ──────────►│             │
     │                                              │              │ ◄────────────────│             │
     │                                              │              │   UPSERT vulnerability_sources │
     │                                              │              │   UPSERT cvss_scores, kev_flags│
     │                                              │              │  ──────────────────────────────►
     │                                              │              │   enqueue score_vuln(id) ─────►│
     │                                                                              │
     │                                              ◄── score_vuln picked up                       │
     │                                              │              │  build_context (read)         │
     │                                              │              │  ◄────────────────────────────│
     │                                              │              │  provider.score()             │
     │                                              │              │  UPSERT priority_scores ──────►│
     │                                              │              │                               │
   (exposure recheck — a deferred path via the `rescan_all_projects` cron once a day,
    or manually via POST /v1/projects/{id}/scan; see diagram 3.2.)
```

### 3.2 Project registration → clone → scan → findings

```
client           api_gateway        Postgres        arq queue        Worker         FS / Trivy        Postgres
   │                  │                │                │                │                │                │
POST /v1/projects ───►│                │                │                │                │                │
   │                  │ INSERT projects (workspace_path set up front) ──►│                │                │
   │                  ◄── 201 ProjectRead ─────────────────────────────────────────────────                │
POST /v1/projects/{id}/scan ─►│                                          │                │                │
   │                  │ get(Project) ──────────────►                                                       │
   │                  │ ◄────────────────                                                                  │
   │                  │ enqueue scan_project(id) ───────────────────────►│                                 │
   │                  ◄── 200 ScanTriggerResponse ──                     │                                 │
                                                                          │  clone_or_link_project ───────►│
                                                                          │  (git clone --depth 1  /  symlink)
                                                                          │  TrivyRunner.run(workspace) ──►│
                                                                          │  ◄── trivy JSON report ────────│
                                                                          │  parse → UPSERT project_dependencies + exposure_findings ───►│
                                                                          │                                                              │
GET /v1/projects/{id}/findings ────────────►│                                                              │
                  │   SELECT findings JOIN vulnerabilities JOIN deps ──►                                  │
                  │   ◄────────────────                                                                    │
                  ◄── 200 FindingsListResponse                                                             │
```

### 3.3 AI-Assisted Prioritization (Claude)

```
caller          api_gateway       arq queue          Worker            Postgres          Anthropic API
   │                │                 │                  │                  │                  │
POST /v1/score/{id}?provider=ai ─►   │                  │                  │                  │
   │                │ enqueue score_vuln(id, "ai") ────►│                  │                  │
   │                ◄── 200 ScoreTriggerResponse        │                  │                  │
                                                         │  get_provider("ai") = ClaudePriorityProvider.from_settings(...)
                                                         │                  │                  │
                                                         │ build_context (SELECT cvss/kev/exploits) ─►│
                                                         │ ◄──────────────                            │
                                                         │  messages.create(                        │
                                                         │     model="claude-opus-4-7",             │
                                                         │     system=[..., cache_control=ephemeral],
                                                         │     tools=[submit_score(schema)],         │
                                                         │     tool_choice=submit_score             │
                                                         │  ) ────────────────────────────────────►│
                                                         │ ◄── tool_use(submit_score, {score, factors, reasoning})
                                                         │                                          │
                                                         │  clamp(score, 0, 10)                     │
                                                         │  UPSERT priority_scores (computed_by="ai")
                                                         │  ────────────────────────────────────►   │
                                                         │                                          │
GET /v1/vulnerabilities?provider=ai ───────►│                                                       │
                  │   LEFT JOIN priority_scores WHERE computed_by="ai"                              │
                  │   ◄────────────────                                                              │
                  ◄── list with AI score                                                            │
```

## 4. Future extensions

* **AI-driven exposure analysis.** Right now `exposure_findings` is the
  mechanical output of Trivy. Claude could be wired on top — the model could
  evaluate real-world exploitability in the context of a specific project
  (how the vulnerable package is used, whether user-controlled input is
  involved).
* **Notifications.** Slack/email webhooks when high-priority
  `exposure_findings` appear or when a dependency lands in KEV.
  Architecturally this is yet another arq task `notify`, which can be
  enqueued at the end of `enrich_vuln`/`scan_project`.
* **Multi-tenant.** Right now the DB is shared. Multi-tenancy would require
  adding `tenant_id` to `projects` (+ derived tables) and row-level
  security in Postgres. The API already supports request-id middleware —
  logging is ready for tenant metadata.
* **Additional sources.** Vendor advisories (Red Hat, Debian), vulndb,
  EPSS score. Through the `EnrichmentSource` protocol, integration is one
  Python file plus a registration call.
* **Splitting out the stub services.** As load grows, collector/enrichment/
  priority/exposure are ready to be promoted to standalone services:
  the business logic is already isolated in `libs/common/<module>/`.
