"""Deterministic rule-based :class:`PriorityProvider`.

Algorithm
=========

1. ``base`` = the largest CVSS base_score among the available versions,
   with priority for modern schemes: ``4.0 > 3.1 > 3.0 > 2.0``. If there
   are no CVSS scores at all — ``base = 5.0`` (neutral default, equivalent
   to CVSS MEDIUM).
2. Multipliers are applied to base:

   * KEV (known active exploitation) -> ×1.5;
     additionally ransomware_use -> ×1.2.
   * ``exploit_count > 0`` (an Exploit-DB entry exists) -> ×1.2;
     otherwise if ``has_public_poc`` is set (for example, a link to a PoC) -> ×1.1.
   * ``modified_at`` within the last 7 days -> ×1.1 (recency boost).

3. ``raw = base * multiplier`` is then clamped into ``[0, 10]``.

The coefficients are chosen so that:

* "KEV + ransomware" (1.5×1.2=1.8) reliably raises CVSS MEDIUM (5.0) into
  the HIGH zone (9.0), but without exploit/recency it does not yet reach
  the maximum — this leaves room for additional amplifiers.
* A publicly available exploit (×1.2) is weaker than KEV — real exploitation
  matters more than potential.
* PoC (×1.1) is weaker than a full exploit.
* The recency bump stays modest (×1.1): a freshly-edited CVE is interesting,
  but importance is primarily defined by impact.

``factors`` always includes ``base_cvss``, ``multiplier`` and ``clamped``
(whether the result was clipped to 10.0). ``reasoning`` is assembled from
the same facts, plus a final "Score: X.X/10".
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import ClassVar

from libs.common.priority.base import (
    CvssData,
    PriorityContext,
    PriorityProvider,
    PriorityResult,
)

# CVSS version priority: the smaller the number — the more current the scheme.
_CVSS_VERSION_RANK: dict[str, int] = {
    "4.0": 0,
    "3.1": 1,
    "3.0": 2,
    "2.0": 3,
}

_DEFAULT_BASE = 5.0
_RECENCY_WINDOW_DAYS = 7

_KEV_MULTIPLIER = 1.5
_RANSOMWARE_MULTIPLIER = 1.2
_EXPLOIT_MULTIPLIER = 1.2
_POC_MULTIPLIER = 1.1
_RECENCY_MULTIPLIER = 1.1


def _select_base_cvss(scores: list[CvssData]) -> tuple[float, str | None]:
    """Return (base_score, version) according to version priority.

    When choosing, first look at the rank of the version (4.0 first); on a
    rank tie — take the higher base_score (in case there are multiple
    3.1 scores from different sources).
    """
    if not scores:
        return _DEFAULT_BASE, None

    def _sort_key(s: CvssData) -> tuple[int, float]:
        # Unknown versions get rank=99 — meaning they lose to every known one.
        rank = _CVSS_VERSION_RANK.get(s.version, 99)
        return (rank, -s.base_score)

    best = min(scores, key=_sort_key)
    return best.base_score, best.version


class RulePriorityProvider(PriorityProvider):
    """Deterministic prioritization provider without external dependencies."""

    name: ClassVar[str] = "rule"

    async def score(self, ctx: PriorityContext) -> PriorityResult:
        base, base_version = _select_base_cvss(ctx.cvss_scores)

        multiplier = 1.0
        factors: dict[str, float | bool | str] = {}
        reasoning_parts: list[str] = []

        if base_version is not None:
            reasoning_parts.append(f"CVSS {base_version} base {base:.1f}")
        else:
            reasoning_parts.append(f"CVSS base {base:.1f} (default, no CVSS data)")

        if ctx.kev is not None:
            multiplier *= _KEV_MULTIPLIER
            factors["kev_known_exploited"] = True
            reasoning_parts.append("KEV (active exploitation)")
            if ctx.kev.ransomware_use:
                multiplier *= _RANSOMWARE_MULTIPLIER
                factors["ransomware_use"] = True
                reasoning_parts.append("ransomware use")

        if ctx.exploit_count > 0:
            multiplier *= _EXPLOIT_MULTIPLIER
            factors["public_exploit"] = True
            factors["exploit_count"] = float(ctx.exploit_count)
            reasoning_parts.append(f"public exploit (x{ctx.exploit_count})")
        elif ctx.has_public_poc:
            multiplier *= _POC_MULTIPLIER
            factors["public_poc"] = True
            reasoning_parts.append("public PoC")

        now = datetime.now(UTC)
        # ctx.modified_at must be timezone-aware (that is what the collector
        # writes), but we guard against naive datetimes for manual calls.
        modified_at = ctx.modified_at
        if modified_at.tzinfo is None:
            modified_at = modified_at.replace(tzinfo=UTC)
        days_since_modified = (now - modified_at).days
        if 0 <= days_since_modified <= _RECENCY_WINDOW_DAYS:
            multiplier *= _RECENCY_MULTIPLIER
            factors["recently_modified"] = True
            reasoning_parts.append("recently modified")

        raw_score = base * multiplier
        clamped = min(10.0, max(0.0, raw_score))

        factors["base_cvss"] = base
        factors["multiplier"] = round(multiplier, 3)
        factors["clamped"] = clamped < raw_score
        if base_version is not None:
            factors["base_cvss_version"] = base_version

        final_score = round(clamped, 2)
        reasoning = " + ".join(reasoning_parts) + f". Score: {final_score}/10"

        return PriorityResult(score=final_score, factors=factors, reasoning=reasoning)


__all__ = ["RulePriorityProvider"]
