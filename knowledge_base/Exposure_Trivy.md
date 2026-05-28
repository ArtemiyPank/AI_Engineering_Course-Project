# Exposure Analysis — Trivy

How the platform turns a registered project into a list of
`exposure_findings`. Schema details for `projects` /
`project_dependencies` / `exposure_findings` are in
`../docs/data_model.md`. This note records the *operational* facts
that decay (Trivy version pin, scan flow, no-lockfile UX gap).

## Trivy version

| Item | Value |
|---|---|
| Pinned version | **`v0.70.0`** |
| Pin location | `docker/Dockerfile.exposure` (env `TRIVY_VERSION`) |
| Install method | Static binary tarball from
  `https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${arch}.tar.gz` |
| Supported architectures | linux/amd64 (`64bit`), linux/arm64 (`ARM64`) |
| Cache | named docker volume `trivy_db` mounted at `/home/app/.cache/trivy` (Trivy reads `TRIVY_CACHE_DIR` env var) |

**Why v0.70.0 specifically:** earlier we tried `v0.57.0` — that
version does not exist on GitHub releases (Aqua skipped the number).
v0.70.0 is the current latest as of 2026-05-28.

**Why static binary, not APT repo:** keeps the image rebuild
deterministic and avoids GPG-key rotation maintenance.

## Scan flow

```
POST /v1/projects/{id}/scan
   └── enqueue scan_project(project_id)
        └── worker.scan_project (Dockerfile.exposure image; UID 1000)
             ├── clone_or_link_project(project, /workspace)
             │    ├── git → git clone --depth 1 <url> /workspace/<name>
             │    ├── local + location inside /workspace → no-op
             │    └── local + location outside  → symlink to /workspace/<name>
             ├── TrivyRunner.scan_fs("/workspace/<name>")
             │    └── trivy fs --format json --quiet [--cache-dir X] <path>
             ├── parse TrivyReport
             ├── for each Trivy package → upsert project_dependencies
             ├── for each Trivy vulnerability:
             │      if vuln_id absent from `vulnerabilities` → INSERT stub row
             │      upsert exposure_findings (project_id, vuln_id, dependency_id)
             └── update project.last_scanned_at
```

`TrivyRunner` is a thin async wrapper over `asyncio.create_subprocess_
exec(["trivy", "fs", "--format", "json", "--quiet", <path>])`. No
`shell=True`. Timeout configurable (default 300 s); on expiry calls
`process.kill()` and raises `TrivyError`.

## `scan_status` — derived from the scan result

The API endpoint `GET /v1/projects/{id}` and `GET /v1/projects`
return a `ProjectRead` payload with a derived `scan_status` field:

| Value | When |
|---|---|
| `not_scanned` | `last_scanned_at` is `NULL` (scan never ran) |
| `no_manifests` | scan ran (`last_scanned_at` not null) but Trivy parsed 0 packages → likely no recognized lockfiles |
| `clean` | packages found, 0 findings |
| `vulnerable` | packages found and at least one finding |

This was added on 2026-05-28 to fix a UX gap: before this field, a
clean scan and an unscannable project looked identical (both showed
0 findings). The Streamlit dashboard now shows a warning banner
listing the requirement for lockfiles when any project has
`scan_status == "no_manifests"`.

## What Trivy does and does NOT scan

Trivy's `fs` scanner requires **resolved lockfiles** to produce
vulnerability findings. Without a lockfile, Trivy can't determine
transitive dependency versions and silently emits an empty package
list.

### Recognized lockfiles (non-exhaustive)

| Ecosystem | Lockfile |
|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json` |
| yarn | `yarn.lock` |
| pnpm | `pnpm-lock.yaml` |
| Python (pip) | `requirements.txt` (pinned), `Pipfile.lock`, `poetry.lock` |
| Go | `go.mod` + `go.sum` |
| Ruby | `Gemfile.lock` |
| Rust | `Cargo.lock` |
| .NET | `packages.lock.json` |
| Java | `pom.xml` (with full version pins), `gradle.lockfile` |

### Manifests Trivy will NOT scan without a lockfile

- `package.json` alone (no `package-lock.json` / `yarn.lock`).
- `.csproj` alone (no `packages.lock.json`). Generated via
  `dotnet restore --use-lock-file`.
- `requirements.in`, `setup.py`, `pyproject.toml` without
  `requirements.txt`.

**Decision (2026-05-28):** we do NOT attempt to auto-generate
lockfiles inside the worker. That would require shipping `npm`,
`pnpm`, `dotnet`, `pip`, etc. in the worker image (huge), and the
generated lockfile would not reflect the user's actual resolved
versions anyway. Instead we surface `scan_status: no_manifests`
clearly in the API/dashboard.

## Stub-vulnerability creation

When `analyze_project` sees a `TrivyVulnerability.VulnerabilityID`
that is absent from our `vulnerabilities` table, it inserts a stub
row via `INSERT ... ON CONFLICT DO NOTHING RETURNING id`:

```python
{
    "id":      "<CVE-id>",
    "raw":     {... Trivy payload ..., "source": "trivy"},
    "summary": trivy_vuln.Title,
    "severity_raw": trivy_vuln.Severity,
    "modified_at":  now(),
}
```

This satisfies the FK on `exposure_findings.vuln_id`. The next
enrichment cycle (manual `POST /v1/enrich/{id}` or the regular
`pull_osv` cron) backfills the proper OSV / NVD / GHSA data.

`ExposureStats.vulns_unknown` is incremented for each stub created.

## Workspace volume

| Mount target | Volume | Mounted in |
|---|---|---|
| `/workspace` | `projects_workspace` | `worker`, `exposure` |
| `/home/app/.cache/trivy` | `trivy_db` | `worker`, `exposure` |

The base `Dockerfile.python` creates `/workspace` with `app:app`
ownership so that mounting an empty named volume on top inherits
correct permissions. Without that, the worker (UID 1000) gets
`PermissionError` when trying to `mkdir /workspace/<name>`.

## Operational gotchas

- **First scan is slow** (~30–60 s) because Trivy downloads its
  ~700 MB vulnerability DB into `trivy_db`. The cache survives
  container restarts; subsequent scans take ~5 s.
- **The worker image uses `Dockerfile.exposure`** (not
  `Dockerfile.python`) — it needs the Trivy binary plus `git` for
  cloning projects. This is a ~50 MB image-size overhead.
- **Daily rescan cron:** `rescan_all_projects` at 02:00 server time
  enqueues a `scan_project` job for every registered project.
  Documented in [[Background_Jobs]].
