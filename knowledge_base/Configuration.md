# Configuration

Environment variables consumed by the platform. The canonical
template is `.env.example` in the repo root; this note is the
authoritative reference for *why* each variable exists and how
sensitive it is.

For deployment / runtime tuning see `../docs/deployment.md`. This
note records the contract, defaults, and sensitivity.

## Environment variables

| Name | Required? | Default | Purpose | Sensitivity |
|---|---|---|---|---|
| `DATABASE_URL` | **yes** | `postgresql+asyncpg://vuln:vuln@postgres:5432/vuln_analyzer` (compose) | Async SQLAlchemy DSN. `+asyncpg` driver is mandatory. | non-secret (in compose) / secret (in prod) |
| `REDIS_URL` | **yes** | `redis://redis:6379/0` | Arq broker + KEV/EDB cache + OSV checkpoint + rate-limit buckets. | non-secret |
| `POSTGRES_USER` | only for the `postgres` container image | `vuln` | Read by `postgres:16-alpine`. | secret in prod |
| `POSTGRES_PASSWORD` | only for the `postgres` container image | `vuln` | Read by `postgres:16-alpine`. | **secret** |
| `POSTGRES_DB` | only for the `postgres` container image | `vuln_analyzer` | DB name created on first run. | non-secret |
| `POSTGRES_HOST` | no | `postgres` | Compose service hostname; only used to build `DATABASE_URL` outside compose. | non-secret |
| `POSTGRES_PORT` | no | `5432` | Same as above. | non-secret |
| `NVD_API_KEY` | no | empty | Raises NVD rate limit from 5/30s to 50/30s. Without it, the client still works (just slower). Free, instant from <https://nvd.nist.gov/developers/request-an-api-key>. | **secret** |
| `GITHUB_TOKEN` | no (required for GHSA source) | empty | GitHub PAT with `public_repo` + `read:org` scopes. **Without it, `GhsaSource` auto-disables with a warning.** | **secret** |
| `ANTHROPIC_API_KEY` | no (required when `PRIORITY_PROVIDER=claude`) | empty | Claude API key. `ClaudePriorityProvider.from_settings(...)` raises `ValueError` if requested without this set. The registry holds the *type* without instantiating, so absence does not break import. | **secret** |
| `PRIORITY_PROVIDER` | no | `rule` | Default provider for newly-ingested vulns. Allowed: `rule` \| `claude`. | non-secret |
| `LOG_LEVEL` | no | `INFO` | Structlog level. Allowed: `DEBUG`/`INFO`/`WARNING`/`ERROR`. | non-secret |
| `ENVIRONMENT` | no | `development` | Free-form label propagated into log context. Allowed: `development`/`staging`/`production`. | non-secret |
| `COLLECTOR_URL` | no | `http://collector:8000` | Reserved for future per-service REST calls (currently unused — gateway hits DB directly). | non-secret |
| `ENRICHMENT_URL` | no | `http://enrichment:8000` | Reserved. | non-secret |
| `PRIORITY_URL` | no | `http://priority:8000` | Reserved. | non-secret |
| `EXPOSURE_URL` | no | `http://exposure:8000` | Reserved. | non-secret |
| `API_GATEWAY_URL` | no | `http://api_gateway:8000` | Used by the Streamlit dashboard to find the API. | non-secret |
| `TRIVY_CACHE_DIR` | no | `/home/app/.cache/trivy` | Trivy DB cache path. Compose mounts the `trivy_db` named volume here. | non-secret |
| `PROJECTS_WORKSPACE` | no | `/workspace` | Worker workspace path for cloned/linked projects. Compose mounts the `projects_workspace` named volume here. | non-secret |

## How config is loaded

`libs/common/config.py:Settings(BaseSettings)` (pydantic-settings).
Source priority: process env > `.env` file > defaults.

```python
from libs.common.config import get_settings
settings = get_settings()   # cached singleton
```

Validation:
- Required fields (`database_url`, `redis_url`) raise
  `pydantic.ValidationError` if absent.
- `priority_provider` is a `Literal["rule", "claude"]`.
- When `priority_provider == "claude"`, an `@model_validator(mode=
  "after")` requires `anthropic_api_key` to be set (fail-fast at
  startup, not at first request).

## Loading in containers

Compose passes `.env` to every Python service via `env_file: ../.env`
plus per-service `environment:` overrides for `PYTHONPATH=/app`.

The `postgres` container has its own `environment:` block with
`POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` because the
alpine image reads only those exact names.

## Security notes

- `.env` is in `.gitignore` — only `.env.example` is committed.
- `ANTHROPIC_API_KEY` and `GITHUB_TOKEN` must NOT be committed.
- `POSTGRES_PASSWORD=vuln` is the local dev default. Replace before
  any non-localhost deploy.
- There is **no auth on the API gateway** currently. Scope is
  localhost-only; documented in `../docs/deployment.md`. Adding
  auth is a parking-lot item.

## Adding a new env var

1. Add the field to `libs/common/config.py:Settings` with type and
   default (or required).
2. Add the entry to `.env.example` with a comment.
3. Add a row to the table at the top of this file.
4. If the value is consumed by a docker container, add it to the
   relevant service's `environment:` or `env_file:` in
   `docker/docker-compose.yml`.
5. If it's a secret, double-check `.gitignore` and consider whether
   it should go through a separate secret-management mechanism in
   prod (out of scope for MVP).
