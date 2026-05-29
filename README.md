# Vulnerability Analyzer Platform

A microservice platform for continuous collection, enrichment, prioritization
and analysis of software package vulnerabilities. AI Engineering course project.

The platform:

* collects vulnerabilities from OSV;
* enriches them with data from NVD, GHSA, CISA KEV, Exploit-DB;
* computes a priority score (rule-based + AI-assisted via Anthropic Claude);
* matches vulnerabilities against the dependencies of user projects
  via Trivy SCA;
* exposes everything as a REST API and a Streamlit dashboard.

## Required API keys

Before running the stack, copy `.env.example` to `.env` and fill in the
following values **inside `.env`**:

| Variable | Required? | Where to get it | Effect if missing |
|---|---|---|---|
| `ANTHROPIC_API_KEY` | required only if you want AI-assisted scoring (`PRIORITY_PROVIDER=claude`) | <https://console.anthropic.com/settings/keys> | `PRIORITY_PROVIDER=claude` fails at startup; default `rule` provider still works |
| `GITHUB_TOKEN` | strongly recommended | <https://github.com/settings/tokens> — *Generate new token (classic)*, scope `public_repo` is enough | GHSA enrichment source is silently disabled (one warning line in worker logs) |
| `NVD_API_KEY` | optional | <https://nvd.nist.gov/developers/request-an-api-key> (free, instant by email) | NVD requests fall back to the anonymous rate limit (5 req / 30 s instead of 50 / 30 s) |

Example `.env` (do **not** commit):

```ini
ANTHROPIC_API_KEY=sk-ant-api03-...
GITHUB_TOKEN=ghp_...
NVD_API_KEY=...
```

The platform runs **without any keys** — it just uses fewer enrichment
sources and rule-based scoring only.

## Quick start

```bash
cp .env.example .env
# Fill in the keys from the table above (all are optional for a first smoke test).

make up                       # docker compose up --build (see docker/docker-compose.yml)
make demo                     # sanity demo of the stack
```

Once started:

* **API Gateway** (OpenAPI/Swagger): <http://localhost:8000/docs>
* **Dashboard** (Streamlit): <http://localhost:8501>

The full deployment guide, env vars and backup notes live in [docs/deployment.md](docs/deployment.md).

## Documentation

| Document                                            | Contents                                                                              |
|-----------------------------------------------------|---------------------------------------------------------------------------------------|
| [docs/architecture.md](docs/architecture.md)        | Topology, microservices and their responsibilities, data flow, extensibility.         |
| [docs/hld.md](docs/hld.md)                          | High-Level Design: business goals, architectural decisions and trade-offs, sequence diagrams. |
| [docs/data_model.md](docs/data_model.md)            | Description of all 9 tables, indexes, enum fields, ER diagram.                        |
| [docs/api.md](docs/api.md)                          | Full summary of REST endpoints with curl examples and response bodies.                |
| [docs/deployment.md](docs/deployment.md)            | Installation, environment variables, healthchecks, troubleshooting, backup.           |
| [docs/extensibility.md](docs/extensibility.md)      | How to add a new enrichment source, a priority provider, a migration.                 |

## Stack

* Python 3.12, FastAPI, Streamlit
* PostgreSQL 16, Redis 7
* SQLAlchemy 2 (async, asyncpg), Alembic
* Arq (background queue + cron)
* httpx + tenacity, structlog
* Trivy CLI (SCA in the exposure phase)
* Anthropic Claude (model `claude-opus-4-7`) — AI-assisted prioritization

## Development commands

```bash
make up           # bring up the whole stack
make down         # stop it
make logs         # tail compose logs
make test         # pytest unit + fast integration
make test-int     # pytest -m integration (requires docker daemon)
make lint         # ruff check .
make demo         # bash scripts/demo.sh
```

Local dev workflow without docker and other details — see [docs/deployment.md](docs/deployment.md).

## Repository layout

```
services/      microservices (api_gateway, collector, enrichment, priority,
               exposure, dashboard, worker). Business logic lives in libs/common/.
libs/common/   shared modules: db models, schemas, source clients,
               enrichment, priority (rule + claude), exposure, trivy.
migrations/    Alembic migrations 0001..0004.
docker/        Dockerfile.python, Dockerfile.exposure (with Trivy), docker-compose.yml.
docs/          architectural documentation (see the table above).
tests/         pytest: unit + integration (testcontainers).
fixtures/      sample projects for the exposure demo.
scripts/       helper scripts (demo.sh).
```
