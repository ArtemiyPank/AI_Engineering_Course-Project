"""Unit tests of the :mod:`libs.common.priority.base` contract."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest

from libs.common.priority import (
    CvssData,
    KevData,
    PriorityContext,
    PriorityProvider,
    PriorityResult,
    RulePriorityProvider,
)


# ---------------------------------------------------------------------------
# 1. PriorityProvider — abstract: cannot be instantiated.
# ---------------------------------------------------------------------------
def test_priority_provider_is_abstract() -> None:
    with pytest.raises(TypeError):
        PriorityProvider()  # type: ignore[abstract]


# ---------------------------------------------------------------------------
# 2. PriorityContext/PriorityResult instantiate with the correct types.
# ---------------------------------------------------------------------------
def test_priority_context_holds_expected_fields() -> None:
    modified = datetime(2026, 5, 20, tzinfo=UTC)
    ctx = PriorityContext(
        vuln_id="CVE-2026-0001",
        aliases=["GHSA-aaaa-bbbb-cccc"],
        summary="Demo",
        modified_at=modified,
        published_at=None,
        cvss_scores=[CvssData(version="3.1", base_score=7.5)],
        kev=KevData(date_added=modified.date(), ransomware_use=False),
        exploit_count=2,
        has_public_poc=True,
    )

    assert ctx.vuln_id == "CVE-2026-0001"
    assert ctx.aliases == ["GHSA-aaaa-bbbb-cccc"]
    assert ctx.summary == "Demo"
    assert ctx.modified_at == modified
    assert ctx.published_at is None
    assert ctx.cvss_scores[0].base_score == 7.5
    assert ctx.kev is not None and ctx.kev.ransomware_use is False
    assert ctx.exploit_count == 2
    assert ctx.has_public_poc is True


def test_priority_context_defaults() -> None:
    """cvss_scores/kev/exploit_count/has_public_poc must have sensible defaults."""
    ctx = PriorityContext(
        vuln_id="CVE-2026-0002",
        aliases=[],
        summary=None,
        modified_at=datetime.now(UTC),
        published_at=None,
    )
    assert ctx.cvss_scores == []
    assert ctx.kev is None
    assert ctx.exploit_count == 0
    assert ctx.has_public_poc is False


def test_priority_result_holds_expected_fields() -> None:
    res = PriorityResult(
        score=9.0,
        factors={"base_cvss": 5.0, "kev_known_exploited": True, "multiplier": 1.8},
        reasoning="CVSS 3.1 base 5.0 + KEV + ransomware. Score: 9.0/10",
    )
    assert res.score == 9.0
    assert res.factors["kev_known_exploited"] is True
    assert "Score" in res.reasoning


# ---------------------------------------------------------------------------
# 3. RulePriorityProvider.name == "rule".
# ---------------------------------------------------------------------------
def test_rule_provider_name() -> None:
    assert RulePriorityProvider.name == "rule"
    # And on an instance too:
    assert RulePriorityProvider().name == "rule"
