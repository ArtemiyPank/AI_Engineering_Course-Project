# Tooling and Skills

Project-level tooling decisions that aren't architectural — Claude
Code skills, slash commands, test/lint conventions, dev workflow.

## Claude Code slash commands

Installed in the repo at `.claude/commands/` (per-project, committed)
and mirrored in `~/.claude/commands/` (per-user, not committed).

| Command | File | Purpose |
|---|---|---|
| `/work-meeting` | `.claude/commands/work-meeting.md` | Facilitates a structured 6-stage iteration meeting and saves the transcript to `meetings/YYYY-MM-DD.md`. Source: course staff. |
| `/kb-update` | `.claude/commands/kb-update.md` | Updates this knowledge base based on the current conversation context. Routes changes by subsystem and appends a session-log entry. Source: project-specific. |

### `/work-meeting`

- **Trigger:** type `/work-meeting` in a Claude Code session inside
  this repo.
- **Behavior:** Claude walks through 6 stages (Progress Review →
  Tasks/DOD → Plan/Resources → POV → Peer Feedback → Documentation),
  pausing after each stage for confirmation. The final stage writes a
  transcript to `meetings/<today>.md`.
- **Why it's important:** the course graders specifically asked to
  see the team's *process and reasoning*, not only the final code.
  Meeting transcripts are the artifact that surfaces that process.
- **Solo dev usage:** the skill description says "team of five" but
  works fine for a single person — the `## Team` section just lists
  one author. Decisions and DODs are still recorded the same way.
- **Existing meetings:** `meetings/2026-05-26.md`, `meetings/
  2026-05-27.md`, `meetings/2026-05-28.md`.

### `/kb-update`

- **Trigger:** type `/kb-update` after a working session.
- **Behavior:** Claude inspects the conversation context + `git diff`,
  classifies changes by subsystem, updates the relevant KB files,
  and appends an entry to `Session_Log.md`.
- **Where it routes by default:**
  - DB schema changes → `Migrations_Log.md` + cross-link.
  - API changes → API contracts doc (TBD — currently the docs/
    api.md is authoritative).
  - Enrichment source changes → `Enrichment_Sources.md`.
  - Priority changes → `Priority_Engine.md`.
  - Trivy / exposure → `Exposure_Trivy.md`.
  - Worker / cron → `Background_Jobs.md`.
  - Service topology → `INDEX.md` File Map.
  - Env vars → `Configuration.md`.
  - Tests → `Testing_Strategy.md` (TBD).

## Test / lint / format

| Tool | Version pin | Purpose |
|---|---|---|
| pytest | `>=8.3` | Unit + integration + e2e |
| pytest-asyncio | `>=0.24` | Async test support (`asyncio_mode = "auto"`) |
| pytest-cov | `>=6.0` | Coverage (not enforced in CI) |
| respx | `>=0.21` | Mock httpx requests in unit tests |
| testcontainers | `>=4.8`, extras `[postgres,redis]` | Real Postgres + Redis for integration / e2e |
| fakeredis | `>=2.20`, extras `[lua]` | Used by `TokenBucket` tests; needs Lua interpreter (lupa) for `EVAL` |
| ruff | `>=0.7` | Lint + format. Config in `pyproject.toml`. |
| mypy | `>=1.13` | Light type-checking (strict=False) |

### pytest markers

| Marker | When |
|---|---|
| `integration` | Tests requiring Docker (testcontainers) |
| `slow` | Tests that take noticeably longer |
| `e2e` | Single full-pipeline test in `tests/e2e/` |

Markers are registered in `pyproject.toml:[tool.pytest.ini_options].
markers`. Adding a new marker requires updating that list.

### Ruff config

```toml
[tool.ruff]
line-length = 100
target-version = "py312"

[tool.ruff.lint]
select = ["E", "F", "I", "B", "UP", "ASYNC", "SIM"]
ignore = ["E501", "B008"]   # B008: FastAPI Depends() defaults are idiomatic
```

## Makefile targets

| Target | Command |
|---|---|
| `make up` | `docker compose -f docker/docker-compose.yml up --build -d` |
| `make down` | `docker compose -f docker/docker-compose.yml down` |
| `make logs` | tail compose logs |
| `make test` | pytest unit + fast integration |
| `make test-int` | pytest -m integration (Docker required) |
| `make lint` | ruff check . |
| `make demo` | `bash scripts/demo.sh` |
| `make clean` | clear pycache / pytest cache |

## Conventions

- **TDD when feasible.** Write the failing test first, then the
  implementation. Skip only for trivial config / scaffolding files.
- **`ruff check` + `pytest` must be green** before any code is merged
  into `main`.
- **Self code-review pass** before merging anything substantive.
- **Use Claude / Claude Code aggressively** (the course context). Note
  the AI usage in commit messages or meeting logs so the grader can
  see the working process.
- **English only** for code, docstrings, comments, and docs.
- **No emojis in UI** (Streamlit, error messages) — text labels only.
  Status emojis (`✅ / 🔄 / ❌ / ⏭️`) are OK in `meetings/*.md` because
  they are produced by the `/work-meeting` skill and live in
  documentation, not the user-facing app.
