"""Unit tests for :class:`RulePriorityProvider`."""
from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

import pytest

from libs.common.priority import (
    CvssData,
    KevData,
    PriorityContext,
    RulePriorityProvider,
)

# A deliberately old modified_at: guarantees the recency boost is disabled.
_OLD = datetime(2024, 1, 1, tzinfo=UTC)


def _ctx(
    *,
    cvss: list[CvssData] | None = None,
    kev: KevData | None = None,
    exploit_count: int = 0,
    has_public_poc: bool = False,
    modified_at: datetime | None = None,
) -> PriorityContext:
    return PriorityContext(
        vuln_id="CVE-2026-1000",
        aliases=[],
        summary=None,
        modified_at=modified_at if modified_at is not None else _OLD,
        published_at=None,
        cvss_scores=cvss if cvss is not None else [],
        kev=kev,
        exploit_count=exploit_count,
        has_public_poc=has_public_poc,
    )


# ---------------------------------------------------------------------------
# 4. Base CVSS 7.5, no KEV/exploits/recency -> ~= 7.5.
# ---------------------------------------------------------------------------
async def test_base_cvss_only() -> None:
    provider = RulePriorityProvider()
    res = await provider.score(_ctx(cvss=[CvssData(version="3.1", base_score=7.5)]))
    assert res.score == pytest.approx(7.5)
    assert res.factors["multiplier"] == 1.0
    assert res.factors["base_cvss"] == 7.5
    assert res.factors["clamped"] is False


# ---------------------------------------------------------------------------
# 5. CVSS 7.5 + KEV -> 7.5 * 1.5 = 11.25 -> clamp to 10.0.
# ---------------------------------------------------------------------------
async def test_kev_clamps_to_ten() -> None:
    provider = RulePriorityProvider()
    res = await provider.score(
        _ctx(
            cvss=[CvssData(version="3.1", base_score=7.5)],
            kev=KevData(date_added=date(2026, 1, 1)),
        )
    )
    assert res.score == 10.0
    assert res.factors["kev_known_exploited"] is True
    assert res.factors["clamped"] is True


# ---------------------------------------------------------------------------
# 6. CVSS 5.0 + KEV + ransomware -> 5.0 * 1.5 * 1.2 = 9.0.
# ---------------------------------------------------------------------------
async def test_kev_with_ransomware() -> None:
    provider = RulePriorityProvider()
    res = await provider.score(
        _ctx(
            cvss=[CvssData(version="3.1", base_score=5.0)],
            kev=KevData(date_added=date(2026, 1, 1), ransomware_use=True),
        )
    )
    assert res.score == pytest.approx(9.0)
    assert res.factors["kev_known_exploited"] is True
    assert res.factors["ransomware_use"] is True
    assert res.factors["clamped"] is False


# ---------------------------------------------------------------------------
# 7. CVSS 5.0 + exploit_count=5 -> 5.0 * 1.2 = 6.0.
# ---------------------------------------------------------------------------
async def test_exploit_count_multiplier() -> None:
    provider = RulePriorityProvider()
    res = await provider.score(
        _ctx(
            cvss=[CvssData(version="3.1", base_score=5.0)],
            exploit_count=5,
        )
    )
    assert res.score == pytest.approx(6.0)
    assert res.factors["public_exploit"] is True
    assert res.factors["exploit_count"] == 5.0


# ---------------------------------------------------------------------------
# 8. CVSS 5.0 + has_public_poc (no exploit_count) -> 5.0 * 1.1 = 5.5.
# ---------------------------------------------------------------------------
async def test_public_poc_multiplier() -> None:
    provider = RulePriorityProvider()
    res = await provider.score(
        _ctx(
            cvss=[CvssData(version="3.1", base_score=5.0)],
            has_public_poc=True,
        )
    )
    assert res.score == pytest.approx(5.5)
    assert res.factors["public_poc"] is True
    assert "public_exploit" not in res.factors


async def test_exploit_count_dominates_poc() -> None:
    """If exploit_count>0, the PoC multiplier is not applied (they are exclusive)."""
    provider = RulePriorityProvider()
    res = await provider.score(
        _ctx(
            cvss=[CvssData(version="3.1", base_score=5.0)],
            exploit_count=2,
            has_public_poc=True,
        )
    )
    # 5.0 * 1.2 = 6.0, not 5.0 * 1.2 * 1.1.
    assert res.score == pytest.approx(6.0)
    assert res.factors["public_exploit"] is True
    assert "public_poc" not in res.factors


# ---------------------------------------------------------------------------
# 9. CVSS 5.0 + recently_modified -> 5.0 * 1.1 = 5.5.
# ---------------------------------------------------------------------------
async def test_recency_boost() -> None:
    provider = RulePriorityProvider()
    fresh = datetime.now(UTC) - timedelta(days=2)
    res = await provider.score(
        _ctx(
            cvss=[CvssData(version="3.1", base_score=5.0)],
            modified_at=fresh,
        )
    )
    assert res.score == pytest.approx(5.5)
    assert res.factors["recently_modified"] is True


async def test_recency_window_edge_inclusive() -> None:
    """7 days ago — still counts as recent."""
    provider = RulePriorityProvider()
    edge = datetime.now(UTC) - timedelta(days=7, hours=-1)
    res = await provider.score(
        _ctx(
            cvss=[CvssData(version="3.1", base_score=5.0)],
            modified_at=edge,
        )
    )
    assert res.factors.get("recently_modified") is True


async def test_recency_window_exclusive_after_window() -> None:
    """8 days ago — the recency boost no longer applies."""
    provider = RulePriorityProvider()
    old = datetime.now(UTC) - timedelta(days=8)
    res = await provider.score(
        _ctx(
            cvss=[CvssData(version="3.1", base_score=5.0)],
            modified_at=old,
        )
    )
    assert "recently_modified" not in res.factors


# ---------------------------------------------------------------------------
# 10. All factors combined -> clamped 10.0.
# ---------------------------------------------------------------------------
async def test_all_factors_clamped_to_ten() -> None:
    provider = RulePriorityProvider()
    fresh = datetime.now(UTC) - timedelta(days=1)
    res = await provider.score(
        _ctx(
            cvss=[CvssData(version="4.0", base_score=9.8)],
            kev=KevData(date_added=date(2026, 1, 1), ransomware_use=True),
            exploit_count=3,
            modified_at=fresh,
        )
    )
    assert res.score == 10.0
    assert res.factors["clamped"] is True
    assert res.factors["kev_known_exploited"] is True
    assert res.factors["ransomware_use"] is True
    assert res.factors["public_exploit"] is True
    assert res.factors["recently_modified"] is True


# ---------------------------------------------------------------------------
# 11. No CVSS -> base = 5.0 default.
# ---------------------------------------------------------------------------
async def test_no_cvss_uses_default_base() -> None:
    provider = RulePriorityProvider()
    res = await provider.score(_ctx(cvss=[]))
    assert res.score == pytest.approx(5.0)
    assert res.factors["base_cvss"] == 5.0
    assert "default" in res.reasoning


# ---------------------------------------------------------------------------
# 12. Pick by version priority (V4 > V3.1 > V3.0 > V2).
# ---------------------------------------------------------------------------
async def test_cvss_version_priority_picks_v4() -> None:
    provider = RulePriorityProvider()
    res = await provider.score(
        _ctx(
            cvss=[
                CvssData(version="2.0", base_score=9.0),
                CvssData(version="3.0", base_score=8.5),
                CvssData(version="3.1", base_score=8.0),
                CvssData(version="4.0", base_score=7.0),
            ]
        )
    )
    # Must take 4.0 even though 2.0 gives a higher score.
    assert res.factors["base_cvss"] == 7.0
    assert res.factors["base_cvss_version"] == "4.0"


async def test_cvss_version_priority_falls_back_to_lower() -> None:
    """If 4.0 is missing, pick the best available by rank — here 3.1."""
    provider = RulePriorityProvider()
    res = await provider.score(
        _ctx(
            cvss=[
                CvssData(version="2.0", base_score=9.0),
                CvssData(version="3.0", base_score=8.5),
                CvssData(version="3.1", base_score=8.0),
            ]
        )
    )
    assert res.factors["base_cvss"] == 8.0
    assert res.factors["base_cvss_version"] == "3.1"


async def test_cvss_same_version_picks_highest_score() -> None:
    """Multiple 3.1 scores from different sources — pick the one with the highest base."""
    provider = RulePriorityProvider()
    res = await provider.score(
        _ctx(
            cvss=[
                CvssData(version="3.1", base_score=6.0, base_severity="MEDIUM"),
                CvssData(version="3.1", base_score=8.8, base_severity="HIGH"),
            ]
        )
    )
    assert res.factors["base_cvss"] == 8.8


# ---------------------------------------------------------------------------
# 13. factors contains all applied rules and metadata.
# ---------------------------------------------------------------------------
async def test_factors_include_all_applied_rules() -> None:
    provider = RulePriorityProvider()
    fresh = datetime.now(UTC) - timedelta(days=1)
    res = await provider.score(
        _ctx(
            cvss=[CvssData(version="3.1", base_score=4.0)],
            kev=KevData(date_added=date(2026, 1, 1), ransomware_use=True),
            exploit_count=1,
            modified_at=fresh,
        )
    )
    for key in (
        "base_cvss",
        "multiplier",
        "clamped",
        "kev_known_exploited",
        "ransomware_use",
        "public_exploit",
        "recently_modified",
    ):
        assert key in res.factors, f"factors missing {key}"


# ---------------------------------------------------------------------------
# 14. reasoning is human-readable: contains "CVSS" and "Score".
# ---------------------------------------------------------------------------
async def test_reasoning_is_human_readable() -> None:
    provider = RulePriorityProvider()
    res = await provider.score(
        _ctx(
            cvss=[CvssData(version="3.1", base_score=7.5)],
            kev=KevData(date_added=date(2026, 1, 1)),
            exploit_count=2,
        )
    )
    assert "CVSS" in res.reasoning
    assert "Score" in res.reasoning
    assert "KEV" in res.reasoning
    assert "exploit" in res.reasoning.lower()


async def test_score_is_deterministic() -> None:
    """The same context structure -> the same score (rule-based provider is pure)."""
    provider = RulePriorityProvider()
    ctx = _ctx(
        cvss=[CvssData(version="3.1", base_score=6.4)],
        kev=KevData(date_added=date(2026, 1, 1)),
    )
    r1 = await provider.score(ctx)
    r2 = await provider.score(ctx)
    assert r1.score == r2.score
    assert r1.factors == r2.factors
