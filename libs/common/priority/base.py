"""PriorityProvider contract — plugin interface for vulnerability prioritization.

Several ranking strategies coexist in the platform (deterministic rule-based,
an AI agent on Claude, etc.). All of them implement the single
:class:`PriorityProvider` contract and are selected at runtime by name via
:mod:`libs.common.priority.registry`.

The :class:`PriorityContext` is assembled by the priority service from DB data
(vulnerability + cvss_scores + kev_flag + Exploit-DB sources). It is a read-only
DTO intentionally decoupled from the ORM, so that providers are easy to test
and can run without an active DB session.

The :class:`PriorityResult` includes not only the final score, but also an
explainability payload (``factors``/``reasoning``), which is then stored in
``priority_scores`` and shown in the UI.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import TYPE_CHECKING, ClassVar

if TYPE_CHECKING:
    from libs.common.config import Settings


@dataclass(slots=True)
class CvssData:
    """CVSS score from the contextual payload.

    This is a deliberately simplified copy of :class:`libs.common.enrichment.sources.CvssData`
    without fields the priority provider does not need (impact/exploitability),
    so the provider does not depend on the enrichment package.
    """

    version: str
    base_score: float
    base_severity: str | None = None
    vector: str | None = None


@dataclass(slots=True)
class KevData:
    """KEV flag in a shape convenient for the priority provider."""

    date_added: date
    due_date: date | None = None
    ransomware_use: bool = False


@dataclass(slots=True)
class PriorityContext:
    """Everything the provider needs to make a judgement.

    The context is deterministic: the same set of data -> the same score
    from the rule-based provider.
    """

    vuln_id: str
    aliases: list[str]
    summary: str | None
    modified_at: datetime
    published_at: datetime | None
    cvss_scores: list[CvssData] = field(default_factory=list)
    kev: KevData | None = None
    exploit_count: int = 0
    has_public_poc: bool = False


@dataclass(slots=True)
class PriorityResult:
    """Prioritization result.

    * ``score`` — final score 0..10 (rounded to 2 decimal places).
    * ``factors`` — dict of applied rules/multipliers for explainability.
    * ``reasoning`` — human-readable explanation; the rule-based provider keeps
      it short, the Claude provider may expand it into a longer text.
    """

    score: float
    factors: dict[str, float | bool | str]
    reasoning: str


class PriorityProvider(abc.ABC):
    """Base class for a prioritization provider.

    Subclasses must:

    * set a class-level ``name`` attribute (used by the registry);
    * implement the async :meth:`score` method.

    An async signature is needed because the Claude provider will go over
    the network; the rule-based one just returns the result immediately.
    """

    name: ClassVar[str]

    @classmethod
    def from_settings(cls, settings: Settings) -> PriorityProvider:
        """Construct the provider from global :class:`Settings`.

        Default implementation — ``cls()`` with no arguments. Providers that
        need secrets (for example, ``ClaudePriorityProvider``), override this
        method and pull values from ``settings``.

        The method is needed by the registry (:func:`libs.common.priority.registry.get_provider`)
        so it can instantiate any provider by name without knowing its
        dependencies.
        """
        return cls()

    @abc.abstractmethod
    async def score(self, ctx: PriorityContext) -> PriorityResult:
        """Return :class:`PriorityResult` for the given context."""


__all__ = [
    "CvssData",
    "KevData",
    "PriorityContext",
    "PriorityProvider",
    "PriorityResult",
]
