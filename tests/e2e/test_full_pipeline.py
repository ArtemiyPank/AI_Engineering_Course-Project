"""End-to-end test of the full Vulnerability Analyzer Platform chain.

The ``test_full_pipeline_collect_to_findings`` scenario drives the entire
platform from the first OSV record through to a project finding and the
API response:

::

    [Mock OSV] -> pull_osv -> vulnerabilities in DB
                    |
             enrich_vuln (xN)
                  | [Mock NVD/GHSA/KEV/ExploitDB]
             vulnerability_sources, cvss_scores, kev_flags
                  |
             score_vuln (rule + claude)
                  | [Mock Anthropic for the claude path]
             priority_scores
                  |
    [Register project (local path)] -> scan_project
                  | [Mock TrivyRunner]
             project_dependencies, exposure_findings
                  |
    [API Gateway calls] — GET /v1/vulnerabilities (sorted by priority)
                        — GET /v1/projects/{id}/findings (joined data)

No external HTTP is hit: OSV — via ``respx``, the other enrichment
sources are replaced with ``MagicMock`` instances with a preset
``SourceResult``. Anthropic — :class:`AsyncMock` on ``messages.create``.
Trivy — ``MagicMock`` with ``scan_fs`` -> :class:`TrivyReport` from a fixture.
"""
from __future__ import annotations

import io
import json
import zipfile
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
import respx
from httpx import Response

from tests.e2e.conftest import (
    Stack,
    StubArqPool,
    _truncate_all,
    fresh_session,
    make_mock_source,
)

pytestmark = pytest.mark.e2e


# ---------------------------------------------------------------------------
# Test data helpers.
# ---------------------------------------------------------------------------
def _osv_record(
    vuln_id: str,
    aliases: list[str],
    summary: str,
    modified: str,
    *,
    severity_vector: str | None = None,
) -> dict:
    """Minimally valid OSV payload (compatible with Pydantic v1.6).

    ``modified`` — ISO-8601, ``severity`` is optional (CVSS_V3 vector).
    """
    rec: dict = {
        "schema_version": "1.6.0",
        "id": vuln_id,
        "aliases": list(aliases),
        "summary": summary,
        "modified": modified,
        "affected": [],
        "references": [],
    }
    if severity_vector is not None:
        rec["severity"] = [{"type": "CVSS_V3", "score": severity_vector}]
    return rec


def _build_osv_zip(records: list[dict]) -> bytes:
    """Pack a list of OSV records into a zip — the format expected by OSVClient."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rec in records:
            zf.writestr(f"{rec['id']}.json", json.dumps(rec))
    return buf.getvalue()


def _build_trivy_report(workspace_path: str) -> dict:
    """Minimal TrivyReport JSON with CVE-2019-10744 on lodash@4.17.0.

    Returns a dict — the test side parses it via ``TrivyReport.model_validate``.
    """
    return {
        "SchemaVersion": 2,
        "ArtifactName": workspace_path,
        "ArtifactType": "filesystem",
        "Results": [
            {
                "Target": "package-lock.json",
                "Class": "lang-pkgs",
                "Type": "npm",
                "Packages": [
                    {
                        "ID": "lodash@4.17.0",
                        "Name": "lodash",
                        "Version": "4.17.0",
                    }
                ],
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2019-10744",
                        "PkgName": "lodash",
                        "InstalledVersion": "4.17.0",
                        "FixedVersion": "4.17.12",
                        "Severity": "CRITICAL",
                        "Title": "lodash: Prototype Pollution in defaultsDeep",
                        "Description": "Prototype Pollution via defaultsDeep.",
                        "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2019-10744",
                        "References": [
                            "https://nvd.nist.gov/vuln/detail/CVE-2019-10744",
                        ],
                    }
                ],
            }
        ],
    }


def _claude_tool_use_response(score: float, reasoning: str = "AI says so."):
    """Build a mock Anthropic response with a single tool_use block.

    Emulates ``Message.content = [ToolUseBlock(...)]`` — this is exactly
    what :meth:`ClaudePriorityProvider._extract_tool_input` parses.
    """
    block = SimpleNamespace(
        type="tool_use",
        name="submit_score",
        input={
            "score": score,
            "factors": {"cvss": 10.0, "kev": True, "model": "claude-opus-4-7"},
            "reasoning": reasoning,
        },
    )
    return SimpleNamespace(content=[block])


# ---------------------------------------------------------------------------
# Main test.
# ---------------------------------------------------------------------------
async def test_full_pipeline_collect_to_findings(
    pg_redis_stack: Stack,
    app_client,
    tmp_path: Path,
) -> None:
    """Full scenario: OSV -> enrich -> score -> register project -> scan -> findings."""
    from redis.asyncio import Redis
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from libs.common.clients.osv import OSVClient
    from libs.common.db.models import (
        CvssScore,
        ExposureFinding,
        KevFlag,
        PriorityScore,
        Project,
        ProjectDependency,
        Vulnerability,
        VulnerabilityHistory,
        VulnerabilitySource,
    )
    from libs.common.enrichment import CvssData, KevData, SourceResult
    from libs.common.exposure import (
        ProjectRegistration,
        register_project,
    )
    from libs.common.priority import ClaudePriorityProvider, RulePriorityProvider
    from libs.common.priority.service import score_vulnerability
    from libs.common.schemas.trivy import TrivyReport
    from services.worker.main import enrich_vuln, pull_osv, scan_project, score_vuln

    stack = pg_redis_stack
    await _truncate_all(stack.pg_url)

    # === Phase A: Collector =================================================
    # Three OSV records: Log4Shell, the lodash CVE, and a third "stub" — no CVSS.
    now_iso = datetime.now(UTC).isoformat()
    osv_records = [
        _osv_record(
            "GHSA-jfh8-c2jp-5v3q",
            aliases=["CVE-2021-44228"],
            summary="Apache Log4j2 JNDI lookups — Log4Shell",
            modified="2024-05-10T10:00:00Z",
            severity_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ),
        _osv_record(
            "CVE-2019-10744",
            aliases=[],
            summary="lodash Prototype Pollution in defaultsDeep",
            modified="2024-05-11T10:00:00Z",
            severity_vector="CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ),
        _osv_record(
            "CVE-2024-00000",
            aliases=[],
            summary="Made-up safe vulnerability — no enrichment data.",
            modified=now_iso,
        ),
    ]
    osv_zip = _build_osv_zip(osv_records)

    engine = create_async_engine(stack.pg_url, future=True)
    session_maker = async_sessionmaker(engine, expire_on_commit=False)

    redis = Redis.from_url(stack.redis_url, decode_responses=False)
    stub_pool = StubArqPool()

    try:
        async with respx.mock() as router:
            router.get(
                "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
            ).mock(return_value=Response(200, content=osv_zip))

            async with OSVClient() as osv_client:
                ctx_collector: dict = {
                    "db_session_maker": session_maker,
                    "redis": redis,
                    "osv_client": osv_client,
                    "_redis": stub_pool,  # arq pool stub
                }
                pull_stats = await pull_osv(ctx_collector, ecosystem="PyPI")

        assert pull_stats == {
            "new": 3,
            "updated": 0,
            "unchanged": 0,
            "errors": 0,
        }, f"pull_osv stats unexpected: {pull_stats}"

        # The collector enqueues enrich_vuln for every new record.
        enqueued_enrich = [c for c in stub_pool.calls if c[0] == "enrich_vuln"]
        assert len(enqueued_enrich) == 3

        # All 3 records in the DB, + one history row each.
        async for session in fresh_session(stack.pg_url):
            vuln_ids = sorted(
                (await session.execute(select(Vulnerability.id))).scalars().all()
            )
            assert vuln_ids == sorted(
                [r["id"] for r in osv_records]
            ), f"vulnerabilities mismatch: {vuln_ids}"
            history_count = len(
                (await session.execute(select(VulnerabilityHistory.id))).scalars().all()
            )
            assert history_count == 3  # initial snapshot per vuln

        # === Phase B: Enrichment ===========================================
        # We prepare SourceResults and call enrich_vuln for each vuln with
        # substituted sources. In a real worker startup they would come
        # via register_default_sources(SourceClients(...)); here we put
        # them in directly — the behavior is identical.
        log4shell_results = {
            "nvd": SourceResult(
                source="nvd",
                raw={"id": "CVE-2021-44228", "via": "nvd"},
                cvss=[
                    CvssData(
                        version="3.1",
                        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        base_score=10.0,
                        base_severity="CRITICAL",
                        source="nvd",
                    )
                ],
            ),
            "ghsa": None,
            "kev": SourceResult(
                source="kev",
                raw={"cveID": "CVE-2021-44228"},
                kev=KevData(
                    date_added=date(2021, 12, 10),
                    due_date=date(2021, 12, 24),
                    vendor_project="Apache",
                    product="Log4j2",
                    vulnerability_name="Log4Shell",
                    ransomware_use=True,
                    notes="actively exploited",
                ),
            ),
            "exploitdb": SourceResult(
                source="exploitdb",
                raw={
                    "exploits": [
                        {"id": 1, "description": "Log4Shell PoC #1"},
                        {"id": 2, "description": "Log4Shell PoC #2"},
                        {"id": 3, "description": "Log4Shell metasploit"},
                    ]
                },
            ),
        }
        lodash_results = {
            "nvd": SourceResult(
                source="nvd",
                raw={"id": "CVE-2019-10744", "via": "nvd"},
                cvss=[
                    CvssData(
                        version="3.1",
                        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        base_score=6.5,
                        base_severity="MEDIUM",
                        source="nvd",
                    )
                ],
            ),
            "ghsa": None,
            "kev": None,
            "exploitdb": SourceResult(
                source="exploitdb",
                raw={"exploits": [{"id": 7, "description": "lodash PoC"}]},
            ),
        }
        empty_results = {
            "nvd": None,
            "ghsa": None,
            "kev": None,
            "exploitdb": None,
        }

        per_vuln_results = {
            "GHSA-jfh8-c2jp-5v3q": log4shell_results,
            "CVE-2019-10744": lodash_results,
            "CVE-2024-00000": empty_results,
        }

        for vuln_id, results in per_vuln_results.items():
            sources = [
                make_mock_source(name, result)
                for name, result in results.items()
            ]
            ctx_enrich: dict = {
                "db_session_maker": session_maker,
                "enrichment_sources": sources,
                "_redis": stub_pool,
            }
            er_stats = await enrich_vuln(ctx_enrich, vuln_id)
            assert er_stats.get("error") is None, f"enrich failed for {vuln_id}"

        # enrich_vuln additionally enqueues score_vuln for every enriched
        # vulnerability — verify this.
        enqueued_score = [c for c in stub_pool.calls if c[0] == "score_vuln"]
        assert len(enqueued_score) == 3

        # DB contents after enrichment.
        async for session in fresh_session(stack.pg_url):
            sources_log4 = (
                await session.execute(
                    select(VulnerabilitySource.source).where(
                        VulnerabilitySource.vuln_id == "GHSA-jfh8-c2jp-5v3q"
                    )
                )
            ).scalars().all()
            # nvd + kev + exploitdb (ghsa was None -> skipped)
            assert set(sources_log4) == {"nvd", "kev", "exploitdb"}

            cvss_rows = (
                await session.execute(select(CvssScore))
            ).scalars().all()
            # 2 CVSS rows: for Log4Shell and lodash; the empty vuln has none.
            assert len(cvss_rows) == 2
            cvss_vuln_ids = {r.vuln_id for r in cvss_rows}
            assert cvss_vuln_ids == {"GHSA-jfh8-c2jp-5v3q", "CVE-2019-10744"}

            kev_rows = (await session.execute(select(KevFlag))).scalars().all()
            assert len(kev_rows) == 1
            assert kev_rows[0].vuln_id == "GHSA-jfh8-c2jp-5v3q"
            assert kev_rows[0].ransomware_use is True

        # === Phase C: Priority Engine (rule) =================================
        for vuln_id in ("GHSA-jfh8-c2jp-5v3q", "CVE-2019-10744", "CVE-2024-00000"):
            ctx_score: dict = {
                "db_session_maker": session_maker,
            }
            result = await score_vuln(ctx_score, vuln_id, provider_name="rule")
            assert result.get("error") is None
            assert result["provider"] == "rule"

        async for session in fresh_session(stack.pg_url):
            rule_rows = (
                await session.execute(
                    select(PriorityScore).where(PriorityScore.computed_by == "rule")
                )
            ).scalars().all()
            assert len(rule_rows) == 3
            scores_by_vuln = {r.vuln_id: r.score for r in rule_rows}
            # Log4Shell: CVSS 10.0 x KEV(1.5) x ransomware(1.2) x exploit(1.2) > 10 -> clamp.
            assert scores_by_vuln["GHSA-jfh8-c2jp-5v3q"] == 10.0
            # lodash: CVSS 6.5 x exploit(1.2) = 7.8 — no KEV.
            assert scores_by_vuln["CVE-2019-10744"] == pytest.approx(7.8, rel=1e-3)
            # Stub: no CVSS -> default 5.0; recency-bump may add x1.1.
            stub_score = scores_by_vuln["CVE-2024-00000"]
            assert stub_score < scores_by_vuln["CVE-2019-10744"]
            # Each prioritization logic: log > lodash > stub.
            assert (
                scores_by_vuln["GHSA-jfh8-c2jp-5v3q"]
                > scores_by_vuln["CVE-2019-10744"]
                > stub_score
            )

        # === Phase D: Priority (claude provider via mocked SDK) =============
        # Substitute ``messages.create`` on the Claude provider. We use the
        # explicit constructor with a pre-built client so we do not hit the
        # real AsyncAnthropic (which does not load via the registry without
        # an API key).
        fake_anthropic = MagicMock()
        fake_anthropic.messages = MagicMock()
        fake_anthropic.messages.create = AsyncMock(
            return_value=_claude_tool_use_response(score=9.5, reasoning="critical")
        )
        # Mock close as a coroutine no-op.
        fake_anthropic.close = AsyncMock(return_value=None)
        claude_provider = ClaudePriorityProvider(client=fake_anthropic)

        async for session in fresh_session(stack.pg_url):
            claude_res = await score_vulnerability(
                session, "GHSA-jfh8-c2jp-5v3q", claude_provider
            )
        assert claude_res.score == 9.5
        # Anthropic must be called exactly once.
        assert fake_anthropic.messages.create.await_count == 1

        async for session in fresh_session(stack.pg_url):
            claude_row = (
                await session.execute(
                    select(PriorityScore).where(
                        PriorityScore.vuln_id == "GHSA-jfh8-c2jp-5v3q",
                        PriorityScore.computed_by == "claude",
                    )
                )
            ).scalar_one()
            assert claude_row.score == 9.5
            assert claude_row.reasoning == "critical"
            # raw_score / clamped are propagated by ClaudePriorityProvider.
            assert "raw_score" in claude_row.factors
            assert claude_row.factors["model"] == ClaudePriorityProvider.MODEL

        # === Phase E: Project registration + scan ===========================
        # Create a local project with a fake package-lock.json: a real Trivy
        # would read it, but we mock it out.
        src_dir = tmp_path / "vulnerable-app"
        src_dir.mkdir()
        (src_dir / "package.json").write_text(
            json.dumps({"name": "vulnerable-app", "version": "1.0.0"})
        )
        (src_dir / "package-lock.json").write_text(
            json.dumps(
                {
                    "name": "vulnerable-app",
                    "version": "1.0.0",
                    "lockfileVersion": 3,
                    "packages": {
                        "node_modules/lodash": {"version": "4.17.0"},
                    },
                }
            )
        )

        workspace_root = tmp_path / "workspace"
        workspace_root.mkdir()

        # 1) Project registration in the DB.
        async for session in fresh_session(stack.pg_url):
            registration = ProjectRegistration(
                name="vulnerable-app",
                source_type="local",
                location=str(src_dir),
            )
            project = await register_project(session, registration, workspace_root)
            project_id = project.id

        # 2) Mock Trivy + run scan_project via the worker task. scan_project
        #    first calls clone_or_link_project — for a local source-type this
        #    is a symlink to src_dir. This is real I/O, but harmless (tmp_path).
        trivy_report = TrivyReport.model_validate(
            _build_trivy_report(str(workspace_root / "vulnerable-app"))
        )
        runner = MagicMock()
        runner.scan_fs = AsyncMock(return_value=trivy_report)

        ctx_scan: dict = {
            "db_session_maker": session_maker,
            "trivy_runner": runner,
            "workspace_root": workspace_root,
        }
        scan_result = await scan_project(ctx_scan, project_id)
        assert scan_result.get("error") is None, scan_result
        assert scan_result["packages_seen"] == 1
        assert scan_result["findings_new"] == 1

        async for session in fresh_session(stack.pg_url):
            deps = (
                await session.execute(
                    select(ProjectDependency).where(
                        ProjectDependency.project_id == project_id
                    )
                )
            ).scalars().all()
            assert len(deps) == 1
            assert deps[0].package == "lodash"
            assert deps[0].version == "4.17.0"

            findings = (
                await session.execute(
                    select(ExposureFinding).where(
                        ExposureFinding.project_id == project_id
                    )
                )
            ).scalars().all()
            assert len(findings) == 1
            assert findings[0].vuln_id == "CVE-2019-10744"

            scanned = await session.get(Project, project_id)
            assert scanned is not None
            assert scanned.last_scanned_at is not None

        # === Phase F: API integration =======================================
        # 1) GET /v1/vulnerabilities?order_by=priority -> Log4Shell first.
        resp = await app_client.get(
            "/v1/vulnerabilities",
            params={"order_by": "priority", "provider": "rule"},
        )
        assert resp.status_code == 200, resp.text
        payload = resp.json()
        assert payload["total"] == 3
        assert payload["items"][0]["id"] == "GHSA-jfh8-c2jp-5v3q"
        assert payload["items"][0]["priority_score"] == 10.0
        # Second is the lodash CVE; the stub is at the end.
        assert payload["items"][1]["id"] == "CVE-2019-10744"
        assert payload["items"][2]["id"] == "CVE-2024-00000"

        # 2) GET /v1/vulnerabilities/{id} for Log4Shell -> details with all
        # enriched fields.
        resp = await app_client.get("/v1/vulnerabilities/GHSA-jfh8-c2jp-5v3q")
        assert resp.status_code == 200, resp.text
        detail = resp.json()
        assert detail["id"] == "GHSA-jfh8-c2jp-5v3q"
        assert "CVE-2021-44228" in detail["aliases"]
        assert set(detail["sources"]) == {"nvd", "kev", "exploitdb"}
        assert len(detail["cvss_scores"]) >= 1
        assert detail["kev_flag"] is not None
        assert detail["kev_flag"]["ransomware_use"] is True
        # Both rule and claude priority_scores are stored.
        provider_names = {p["computed_by"] for p in detail["priority_scores"]}
        assert provider_names == {"rule", "claude"}

        # 3) GET /v1/projects/{id}/findings -> one finding with lodash@4.17.0.
        resp = await app_client.get(f"/v1/projects/{project_id}/findings")
        assert resp.status_code == 200, resp.text
        findings_payload = resp.json()
        assert findings_payload["total"] == 1
        item = findings_payload["items"][0]
        assert item["vuln_id"] == "CVE-2019-10744"
        assert item["package"] == "lodash"
        assert item["version"] == "4.17.0"
        # vuln_summary was pulled from vulnerabilities (filled by the collector).
        assert item["vuln_summary"]

        # === Phase G: side-effect verification ==============================
        # 1) priority_bump_until — staging: can be set manually via the DB
        #    and verify that the priority service reads it without failing.
        async for session in fresh_session(stack.pg_url):
            vuln = await session.get(Vulnerability, "GHSA-jfh8-c2jp-5v3q")
            assert vuln is not None
            vuln.priority_bump_until = datetime.now(UTC) + timedelta(days=1)
            await session.commit()
            # A repeated rule-score does not crash with the bump field set.
            res = await score_vulnerability(
                session, "GHSA-jfh8-c2jp-5v3q", RulePriorityProvider()
            )
            assert res.score == 10.0  # clamped, same as in Phase C

        # 2) vulnerability_history has an initial snapshot for every vuln.
        async for session in fresh_session(stack.pg_url):
            hist_per_vuln = {}
            for row in (
                await session.execute(select(VulnerabilityHistory))
            ).scalars().all():
                hist_per_vuln.setdefault(row.vuln_id, 0)
                hist_per_vuln[row.vuln_id] += 1
            assert hist_per_vuln == {
                "GHSA-jfh8-c2jp-5v3q": 1,
                "CVE-2019-10744": 1,
                "CVE-2024-00000": 1,
            }
    finally:
        await redis.aclose()
        await engine.dispose()
