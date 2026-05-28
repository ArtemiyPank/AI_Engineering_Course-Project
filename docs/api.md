# REST API

Platform base URL: **`http://localhost:8000`** (the `api_gateway` port in
docker-compose).

OpenAPI schema and interactive documentation:

* Swagger UI: `http://localhost:8000/docs`
* Raw JSON: `http://localhost:8000/openapi.json`

All responses are JSON. Requests with a body expect
`Content-Type: application/json`.

`X-Request-ID` (optional header): if the client sends it, it is propagated
to all logs and echoed back in the response. If not sent, a UUID4 is
generated.

## Health

### `GET /healthz`

Service liveness probe. Does not query the DB/Redis — always responds while
the process is alive. Used by the docker healthcheck.

```bash
curl -fsS http://localhost:8000/healthz
```

```json
{"status": "ok", "service": "api_gateway", "version": "0.1.0"}
```

### `GET /readyz`

Readiness probe. Currently responds identically to `/healthz` — kept for
future connection-readiness checks.

```bash
curl -fsS http://localhost:8000/readyz
```

```json
{"status": "ready", "service": "api_gateway"}
```

## Vulnerabilities

### `GET /v1/vulnerabilities`

A paginated list of vulnerabilities enriched with priority fields (LEFT JOIN
`priority_scores` for the chosen provider).

Query parameters:

| Name        | Type                              | Default     | Description                                                                |
|-------------|-----------------------------------|-------------|----------------------------------------------------------------------------|
| `limit`     | `int [1..200]`                    | `50`        | Page size.                                                                 |
| `offset`    | `int >= 0`                        | `0`         |                                                                            |
| `search`    | `string`                          | `null`      | ILIKE over `id` and `summary`.                                             |
| `order_by`  | `priority` / `modified_at`        | `priority`  | `priority` — DESC, NULLS LAST. `modified_at` — DESC.                       |
| `provider`  | `rule` / `ai`                     | `rule`      | Which priority provider to use for the JOIN and sorting.                   |

```bash
curl -fsS 'http://localhost:8000/v1/vulnerabilities?limit=2&provider=rule'
```

```json
{
  "items": [
    {
      "id": "GHSA-xxxx-xxxx-xxxx",
      "aliases": ["CVE-2024-12345"],
      "summary": "Path traversal in foo",
      "severity_raw": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "published_at": "2024-08-01T12:00:00Z",
      "modified_at": "2024-08-15T09:30:00Z",
      "first_seen_at": "2024-08-01T12:05:00Z",
      "last_seen_at": "2026-05-26T03:00:00Z",
      "priority_score": 9.45,
      "priority_provider": "rule",
      "priority_factors": {
        "base_cvss": 9.8,
        "kev_known_exploited": true,
        "multiplier": 1.5
      }
    }
  ],
  "total": 1,
  "limit": 2,
  "offset": 0,
  "order_by": "priority",
  "provider": "rule"
}
```

### `GET /v1/vulnerabilities/{vuln_id}`

A detailed vulnerability card. Includes `history_count`, the list of sources,
all CVSS scores, the KEV flag (if any), and all stored priority scores (rule/ai).

```bash
curl -fsS http://localhost:8000/v1/vulnerabilities/GHSA-xxxx-xxxx-xxxx
```

Possible response codes: `200`, `404` (if the record does not exist).

```json
{
  "id": "GHSA-xxxx-xxxx-xxxx",
  "aliases": ["CVE-2024-12345"],
  "summary": "...",
  "details": "Full description ...",
  "severity_raw": "CVSS:3.1/...",
  "published_at": "2024-08-01T12:00:00Z",
  "modified_at": "2024-08-15T09:30:00Z",
  "first_seen_at": "...",
  "last_seen_at": "...",
  "raw": { "...": "OSV payload" },
  "history_count": 3,
  "sources": ["ghsa", "kev", "nvd", "osv"],
  "cvss_scores": [
    {
      "version": "3.1",
      "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "base_score": 9.8,
      "base_severity": "CRITICAL",
      "source": "nvd"
    }
  ],
  "kev_flag": {
    "date_added": "2024-08-05",
    "due_date": "2024-08-26",
    "vendor_project": "ACME",
    "product": "foo",
    "ransomware_use": false
  },
  "priority_scores": [
    {
      "computed_by": "rule",
      "score": 9.45,
      "factors": {"kev_known_exploited": true, "multiplier": 1.5},
      "reasoning": "CVSS 3.1 base 9.8 + KEV (active exploitation). Score: 9.45/10",
      "computed_at": "2026-05-26T03:00:01Z"
    }
  ]
}
```

## Sync

### `POST /v1/sync/osv`

Enqueue a `pull_osv` task on the Arq queue for the specified OSV ecosystem.
The work itself runs in the worker.

Query parameters:

| Name          | Type       | Default | Description                                                |
|---------------|------------|---------|------------------------------------------------------------|
| `ecosystem`   | `string`   | `PyPI`  | OSV ecosystem name (`PyPI`, `npm`, `Go`, …).               |
| `max_records` | `int >= 1` | `null`  | Optional cap for debugging.                                |

```bash
curl -fsS -X POST 'http://localhost:8000/v1/sync/osv?ecosystem=PyPI&max_records=100'
```

```json
{"ecosystem": "PyPI", "job_id": "a1b2c3...", "status": "queued"}
```

Codes: `200`, `503` (if the Arq pool is not up, e.g. Redis is unreachable).

## Enrich

### `POST /v1/enrich/{vuln_id}`

Enqueue an `enrich_vuln` task for a specific vulnerability. The worker
queries all registered sources (NVD/GHSA/KEV/Exploit-DB), stores raw
payloads in `vulnerability_sources`, and promotes CVSS and KEV. When
complete, it automatically enqueues `score_vuln`.

```bash
curl -fsS -X POST http://localhost:8000/v1/enrich/CVE-2024-12345
```

```json
{"vuln_id": "CVE-2024-12345", "job_id": "...", "status": "queued"}
```

Codes: `200`, `503`.

## Score

### `POST /v1/score/{vuln_id}`

Enqueue a `score_vuln` task (priority scoring).

Query parameters:

| Name       | Type            | Default | Description                                            |
|------------|-----------------|---------|--------------------------------------------------------|
| `provider` | `rule` / `ai`   | `rule`  | Which `PriorityProvider` to use.                       |

```bash
curl -fsS -X POST 'http://localhost:8000/v1/score/CVE-2024-12345?provider=ai'
```

```json
{
  "vuln_id": "CVE-2024-12345",
  "provider": "ai",
  "job_id": "...",
  "status": "queued"
}
```

Codes: `200`, `503`.

## Projects

### `POST /v1/projects`

Register a project. At the handler level this is a synchronous operation
(only a DB insert). The actual clone/symlink is performed by the worker on
the first `scan`.

Body:

```json
{
  "name": "my-app",
  "source_type": "git",
  "location": "https://github.com/owner/repo.git"
}
```

`source_type`: `"local"` or `"git"`. For `local`, `location` is a path
inside the container (mounting into `/workspace` is recommended).

```bash
curl -fsS -X POST http://localhost:8000/v1/projects \
  -H 'Content-Type: application/json' \
  -d '{"name":"my-app","source_type":"git","location":"https://github.com/owner/repo.git"}'
```

Codes:

* `201` — successfully created, returns `ProjectRead`.
* `409 Conflict` — a project with that name already exists.
* `422 Unprocessable Entity` — invalid body (Pydantic).

### `GET /v1/projects`

A paginated list of projects.

| Name     | Type             | Default |
|----------|------------------|---------|
| `limit`  | `int [1..200]`   | `50`    |
| `offset` | `int >= 0`       | `0`     |

```bash
curl -fsS http://localhost:8000/v1/projects
```

```json
{
  "items": [
    {
      "id": 1,
      "name": "my-app",
      "source_type": "git",
      "location": "https://github.com/owner/repo.git",
      "workspace_path": "/workspace/my-app",
      "created_at": "2026-05-26T10:00:00Z",
      "last_scanned_at": null
    }
  ],
  "total": 1
}
```

### `GET /v1/projects/{id}`

Project card. `404` if the project does not exist.

```bash
curl -fsS http://localhost:8000/v1/projects/1
```

### `DELETE /v1/projects/{id}`

Delete a project (FK CASCADE removes dependencies and findings) and clean
up the workspace directory. Returns `204 No Content`. Idempotent — repeated
deletion does not fail.

```bash
curl -fsS -X DELETE http://localhost:8000/v1/projects/1
```

### `GET /v1/projects/{id}/findings`

The list of exposure findings for a project, enriched (`vuln_summary`,
`vuln_severity`, `package`, `version` — via JOINs with `vulnerabilities` and
`project_dependencies`).

| Name     | Type             | Default |
|----------|------------------|---------|
| `limit`  | `int [1..500]`   | `50`    |
| `offset` | `int >= 0`       | `0`     |

```bash
curl -fsS 'http://localhost:8000/v1/projects/1/findings?limit=10'
```

```json
{
  "items": [
    {
      "id": 42,
      "project_id": 1,
      "vuln_id": "GHSA-xxxx-xxxx-xxxx",
      "dependency_id": 7,
      "status": "open",
      "detected_at": "2026-05-26T10:05:00Z",
      "resolved_at": null,
      "vuln_summary": "Path traversal in foo",
      "vuln_severity": "CVSS:3.1/AV:N/...",
      "package": "foo",
      "version": "1.2.3"
    }
  ],
  "total": 1
}
```

Codes: `200`, `404` (if there is no such project — so the client can tell
"no findings" apart from "no project").

### `POST /v1/projects/{id}/scan`

Enqueue a `scan_project` task — the worker clones/links the workspace (if
not done yet) and runs Trivy.

```bash
curl -fsS -X POST http://localhost:8000/v1/projects/1/scan
```

```json
{"project_id": 1, "job_id": "...", "status": "queued"}
```

Codes: `200`, `404` (no such project), `503` (no arq pool).

## Error codes

| Code  | When                                                                                       |
|-------|--------------------------------------------------------------------------------------------|
| `200` | OK for GET and for triggers (the job has been enqueued).                                   |
| `201` | `POST /v1/projects` — project created.                                                     |
| `204` | `DELETE /v1/projects/{id}` — successfully deleted (or already absent).                     |
| `404` | Not found (`vuln_id`, `project_id`).                                                       |
| `409` | Uniqueness conflict (project name already taken).                                          |
| `422` | Pydantic validation (malformed JSON body, invalid `source_type`).                          |
| `503` | Arq pool unavailable — Redis off / unreachable. All endpoints with `enqueue_job` return this. |
