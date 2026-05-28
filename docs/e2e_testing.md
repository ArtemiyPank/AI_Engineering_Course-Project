# End-to-end testing

Vulnerability Analyzer Platform is a microservice platform composed of 5+
independent components (collector, enrichment, priority engine, exposure
analyzer, api_gateway). Unit tests validate each module in isolation;
integration tests guarantee that individual layers work correctly with a
real Postgres. The end-to-end (E2E) test is the last line of defense: it
runs the **full pipeline** of the platform from the first OSV record to a
finding in a project and an API response, catching regressions in
inter-service integration that are invisible to unit/integration tests
taken individually.

## Goal

* Guarantee that the whole chain
  `collector → enrichment → priority (rule + claude) → exposure → API`
  fits together without mismatched signatures, types, or DB contracts.
* Protect against regressions: the slightest breakage in any "middle"
  service blows up the E2E test as a whole, instead of just a single unit
  case.
* Document "how the platform should work end-to-end" — the structure of
  the test is an executable specification of the happy path.

## What is mocked vs. real

### Real (testcontainers)

| Service | Image | Why |
| --- | --- | --- |
| Postgres 16 | `postgres:16-alpine` | Full platform schema via `alembic upgrade head` — migrations 0001…0004 |
| Redis 7 | `redis:7-alpine` | Collector checkpoints, KEV cache |

### Mocked

| Layer | How it is mocked | Where |
| --- | --- | --- |
| OSV API | `respx` on `https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip` | Phase A |
| NVD / GHSA / KEV / Exploit-DB | `MagicMock` sources (`make_mock_source` from `conftest.py`) | Phase B |
| Anthropic SDK | `AsyncMock` on `messages.create`, returning a `tool_use` block | Phase D |
| Trivy CLI | `MagicMock` with `scan_fs = AsyncMock(return_value=TrivyReport)` | Phase E |
| arq pool (`ctx['_redis']`) | `StubArqPool` (records enqueue calls) | the whole worker |

All other parts of the pipeline (collector sync, enrichment orchestration,
priority service, exposure analyzer, ORM, FastAPI routers) execute for
real, nothing is substituted.

## What is checked

The test `tests/e2e/test_full_pipeline.py::test_full_pipeline_collect_to_findings`
drives the platform through 7 phases:

| Phase | What is validated |
| --- | --- |
| **A. Collector** | The mock OSV returns 3 vulnerabilities → `pull_osv` enqueues 3 × `enrich_vuln`, and `vulnerabilities` + `vulnerability_history` appear in the DB. |
| **B. Enrichment** | For each vuln id `enrich_vuln` queries the sources, and `vulnerability_sources`, `cvss_scores`, `kev_flags` appear in the DB. Additionally checks that enrich enqueues `score_vuln`. |
| **C. Priority (rule)** | `score_vuln(provider_name="rule")` writes to `priority_scores`. Ranking contract: Log4Shell > lodash CVE > stub. |
| **D. Priority (claude)** | `score_vulnerability(provider=ClaudePriorityProvider(client=mock))` correctly calls `messages.create` and writes a second row to `priority_scores`. |
| **E. Project + scan** | `register_project` (local source) → `scan_project` via the worker. `project_dependencies` and `exposure_findings` appear in the DB. |
| **F. API integration** | `GET /v1/vulnerabilities?order_by=priority` puts Log4Shell first. `GET /v1/vulnerabilities/{id}` returns aggregated CVSS/KEV/priority. `GET /v1/projects/{id}/findings` returns the finding with the correct package. |
| **G. Side-effects** | `priority_bump_until` does not break a repeated rule-score; `vulnerability_history` has an initial snapshot for each vuln. |

## How to run

### Prerequisites

* A running Docker daemon — testcontainers starts Postgres and Redis
  containers. Without docker the E2E module is silently skipped with a
  clear message (`pytest.skip(f"docker/postgres container unavailable: {exc}")`).
* Installed dev dependencies: `pip install -e .[dev]` (which includes
  `pytest-asyncio`, `respx`, `testcontainers[postgres,redis]`).

### Commands

```bash
# E2E tests only:
pytest -m e2e -v

# Only this file:
pytest tests/e2e/test_full_pipeline.py -v -m e2e

# Full run of unit + integration + e2e (by default e2e is not included
# unless you pass -m; the `e2e` marker is registered in pyproject.toml):
pytest -v -m "unit or integration or e2e"
```

### Without docker (CI without Docker-in-Docker)

The E2E fixtures start by attempting
`PostgresContainer("postgres:16-alpine").start()` and
`RedisContainer("redis:7-alpine").start()`. If docker is unavailable,
`pytest.skip(...)` fires at the fixture level and the entire module is
marked as skipped. This allows keeping E2E tests in the repository and
running them only on CI agents that have docker.

## Architectural notes

* **Worker tasks are invoked directly.** We do not spin up a real
  `arq worker` loop in the test — we call `pull_osv`, `enrich_vuln`,
  `score_vuln`, `scan_project` as ordinary async functions, passing a
  prebuilt `ctx`. This gives strict control over the flow and avoids
  making the test depend on the arq runtime. `ctx['_redis']` is a
  `StubArqPool` stub that simply records enqueue calls.
* **Enrichment sources are substituted, not their HTTP layer.** Mocking
  each of the four clients (NVD/GHSA/KEV/Exploit-DB) would be duplication,
  and a change in the response format of any of these APIs should not
  break the E2E. Instead, we substitute the sources themselves with
  `MagicMock` instances whose `fetch=AsyncMock(return_value=SourceResult(...))`
  — this is equivalent to how `register_default_sources` would have built
  them from real clients, just without HTTP.
* **TrivyRunner is substituted with a MagicMock.** Pulling in the actual
  `trivy` binary and its DB cache would mean +1 GB of downloads and a pile
  of complexity unrelated to the test. `TrivyReport` is assembled by hand
  via `_build_trivy_report` and passed into `analyze_project`.
* **FastAPI app via ASGI transport.** We use
  `httpx.AsyncClient(transport=ASGITransport(app))` directly — no uvicorn
  or separate process needed. The app lifespan is disabled (we do not
  need an arq pool in the gateway), and the `get_session` dependency is
  overridden to a test sessionmaker bound to the testcontainers Postgres.

## Extending the test

* Add new E2E phases following the same template — within one test case,
  sequentially (Phase H, I, …). This preserves the linearity of the
  "executable specification": each subsequent step sees the real DB state
  produced by the previous ones.
* If you want to test failure paths separately (failing source, malformed
  trivy report), put such tests into separate functions — do not mix
  "sad paths" into the main flow.
