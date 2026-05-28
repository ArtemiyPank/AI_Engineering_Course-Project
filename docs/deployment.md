# Deployment

The platform is packaged as docker-compose. All services start with a single
command from the repository root.

## System requirements

| Parameter | Minimum                          | Recommended                          |
|-----------|----------------------------------|--------------------------------------|
| OS        | Linux / macOS / WSL2             | Linux                                |
| Docker    | Docker 24+ with compose v2       | Docker Desktop / Docker Engine 25+   |
| RAM       | 4 GB                             | 8 GB (Trivy DB + PG warmup)          |
| Disk      | 5 GB free                        | 15 GB (Trivy DB ~600 MB, PG, OSV cache) |
| Python    | 3.12 (only for local dev without docker) | 3.12 |

## Installation

```bash
git clone <REPO_URL>
cd AI_Engineering_Course-Project

cp .env.example .env
# Open .env and fill in the secrets (see the table below):
#   ANTHROPIC_API_KEY — for the AI prioritization provider
#   GITHUB_TOKEN      — for GHSA enrichment (without it the source is skipped)
#   NVD_API_KEY       — optional, raises the NVD rate limit from 5/30s to 50/30s

docker compose -f docker/docker-compose.yml up --build
```

On first run:

1. `postgres` starts with an empty `pgdata` volume.
2. The one-shot `migrate` container runs `alembic upgrade head` and exits.
3. After that, `api_gateway`, `worker`, `dashboard`, and the stub services start.
4. On the first project scan Trivy downloads its database (~600 MB) into the
   `trivy_db` volume.

After startup:

* API Gateway: <http://localhost:8000>, OpenAPI: <http://localhost:8000/docs>
* Streamlit UI: <http://localhost:8501>

## Localhost ports

| Port | Purpose                                          |
|------|--------------------------------------------------|
| 8000 | `api_gateway` (FastAPI)                          |
| 8501 | `dashboard` (Streamlit)                          |
| 5432 | `postgres` (exposed to host for DBeaver/psql)    |

The stub services (`collector`, `enrichment`, `priority`, `exposure`) live
only inside the internal docker network and are not published to the host.

## Environment variables

All values are read from `.env` (see `.env.example`). `libs/common/config.py`
parses them via pydantic-settings.

| Name                   | Type           | Default                                              | Description                                                              |
|------------------------|----------------|------------------------------------------------------|--------------------------------------------------------------------------|
| `POSTGRES_USER`        | `string`       | `vuln`                                               | PG user. Used by the `postgres:16-alpine` image.                         |
| `POSTGRES_PASSWORD`    | `string`       | `vuln`                                               | PG password.                                                             |
| `POSTGRES_DB`          | `string`       | `vuln_analyzer`                                      | DB name.                                                                 |
| `POSTGRES_HOST`        | `string`       | `postgres`                                           | DNS name of the service in the compose network.                          |
| `POSTGRES_PORT`        | `int`          | `5432`                                               |                                                                          |
| `DATABASE_URL`         | `string`       | `postgresql+asyncpg://vuln:vuln@postgres:5432/vuln_analyzer` | Full DSN (async).                                                |
| `REDIS_URL`            | `string`       | `redis://redis:6379/0`                               | Redis DSN.                                                               |
| `NVD_API_KEY`          | `string?`      | empty                                                | NVD API key. Without it the rate limit is 5/30s.                         |
| `GITHUB_TOKEN`         | `string?`      | empty                                                | PAT with `public_repo` + `read:org`. Without it the GHSA source is disabled. |
| `ANTHROPIC_API_KEY`    | `string?`      | empty                                                | Anthropic key. Required when `PRIORITY_PROVIDER=claude`.                 |
| `PRIORITY_PROVIDER`    | `rule`/`claude`| `rule`                                               | Default platform provider.                                               |
| `COLLECTOR_URL`        | `string`       | `http://collector:8000`                              | Internal URLs of the stub services (reserved for the split).             |
| `ENRICHMENT_URL`       | `string`       | `http://enrichment:8000`                             |                                                                          |
| `PRIORITY_URL`         | `string`       | `http://priority:8000`                               |                                                                          |
| `EXPOSURE_URL`         | `string`       | `http://exposure:8000`                               |                                                                          |
| `API_GATEWAY_URL`      | `string`       | `http://api_gateway:8000`                            | Used by the Streamlit dashboard.                                         |
| `LOG_LEVEL`            | `DEBUG`/`INFO`/`WARNING`/`ERROR` | `INFO`                            | structlog level.                                                         |
| `ENVIRONMENT`          | `development`/`staging`/`production` | `development`                 | Context. Used only as log metadata.                                      |
| `PROJECTS_WORKSPACE`   | `path`         | `/workspace`                                         | Root for cloned/linked projects in the worker container.                 |
| `TRIVY_CACHE_DIR`      | `path?`        | empty                                                | If set, Trivy uses a custom path for its DB. Defaults to `~/.cache/trivy`. |

## Healthchecks and troubleshooting

Docker healthchecks are defined in `docker/docker-compose.yml`:

* `postgres` — `pg_isready`.
* `redis` — `redis-cli ping`.
* `api_gateway`, `collector`, `enrichment`, `priority`, `exposure` —
  `curl -fsS http://localhost:8000/healthz`.
* `dashboard` — `curl -fsS http://localhost:8501/_stcore/health`.

Common issues:

* **`api_gateway` starts, but `POST /v1/sync/osv` returns `503`.**
  Redis is unreachable or has not come up yet. `app.state.arq_pool=None` —
  look at the `api_gateway` logs for `arq_pool.unavailable`. You can
  restart the container after Redis is up.
* **NVD/GHSA rate-limit errors in the worker logs.** Check `NVD_API_KEY` and
  `GITHUB_TOKEN` — without them the rate limit is strict. `libs.common.ratelimit`
  uses a Redis token bucket to honor the quotas.
* **Trivy fails or hangs on the first scan.** First use means downloading
  the ~600 MB database. Wait 1–3 minutes and look at the `worker` logs.
  The `trivy_db` volume keeps the database between restarts.
* **`migrate` failed.** Check that `postgres` is healthy
  (`docker compose ps`). You can run it manually:
  `docker compose run --rm migrate alembic upgrade head`.
* **`409` when creating a project with the same name.** The name is UNIQUE.
  Delete the old one (`DELETE /v1/projects/{id}`) or choose a different name.
* **Streamlit shows "Failed to connect to api_gateway".** Most likely
  `api_gateway` is not healthy yet. Wait ~20s after `up --build`.

## Logs

All Python services write JSON logs (structlog) to stdout. Viewing:

```bash
docker compose -f docker/docker-compose.yml logs -f api_gateway
docker compose -f docker/docker-compose.yml logs -f worker
docker compose -f docker/docker-compose.yml logs              # all services
```

Every request through `api_gateway` carries a `request_id` — it ties the
handler logs together with background-task logs (easy to search by).

## Backup strategy

Persistent state lives in two named volumes:

* `pgdata` — PostgreSQL data (the important one).
* `redisdata` — Redis (cache + arq results; usually safe to lose).
* `trivy_db` — Trivy DB cache (easily restored; the first scan re-downloads).
* `projects_workspace` — cloned/linked user projects.

Bare-metal PostgreSQL backup:

```bash
# Dump the database (via the running container):
docker compose -f docker/docker-compose.yml exec postgres \
  pg_dump -U vuln vuln_analyzer | gzip > backup-$(date +%F).sql.gz

# Restore:
gunzip -c backup-2026-05-26.sql.gz | \
  docker compose -f docker/docker-compose.yml exec -T postgres \
    psql -U vuln vuln_analyzer
```

A full `pgdata` volume backup (for a bit-level snapshot):

```bash
docker run --rm \
  -v ai_engineering_course-project_pgdata:/data \
  -v "$PWD":/backup \
  alpine \
  tar czf /backup/pgdata-$(date +%F).tar.gz -C /data .
```

## Local development without Docker

Useful for unit tests and quick iteration. Postgres/Redis are still easier
to run in docker, while Python services can run locally.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Start the infrastructure only:
docker compose -f docker/docker-compose.yml up postgres redis migrate

# Run tests:
pytest                       # unit + fast integration with fakeredis
pytest -m integration        # tests that spin up testcontainers (docker daemon required)

# Run a single service locally:
export DATABASE_URL=postgresql+asyncpg://vuln:vuln@localhost:5432/vuln_analyzer
export REDIS_URL=redis://localhost:6379/0
uvicorn services.api_gateway.app.main:app --reload --port 8000

# Run the worker locally:
arq services.worker.main.WorkerSettings

# Linting / formatting:
ruff check .
ruff format .
```
