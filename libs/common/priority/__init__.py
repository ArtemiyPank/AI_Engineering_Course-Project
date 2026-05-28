"""Priority package: the PriorityProvider contract and built-in implementations.

Importing the package automatically registers :class:`RulePriorityProvider`
and :class:`ClaudePriorityProvider` in :mod:`libs.common.priority.registry`.
Registration is lazy — the class *type* is stored, an instance is created
via :meth:`PriorityProvider.from_settings` only on a :func:`get_provider`
call. This allows importing the package in environments without
``ANTHROPIC_API_KEY``: as long as nobody requests the ``"claude"``
provider, the key is not needed.
"""
from __future__ import annotations

from libs.common.priority.base import (
    CvssData,
    KevData,
    PriorityContext,
    PriorityProvider,
    PriorityResult,
)
from libs.common.priority.claude import (
    ClaudePriorityProvider,
    PriorityScoringError,
)
from libs.common.priority.registry import (
    clear_registry,
    get_provider,
    list_providers,
    register,
)
from libs.common.priority.rule import RulePriorityProvider
from libs.common.priority.service import (
    PriorityVulnNotFoundError,
    build_context,
    score_vulnerability,
)

register(RulePriorityProvider)
register(ClaudePriorityProvider)

__all__ = [
    "ClaudePriorityProvider",
    "CvssData",
    "KevData",
    "PriorityContext",
    "PriorityProvider",
    "PriorityResult",
    "PriorityScoringError",
    "PriorityVulnNotFoundError",
    "RulePriorityProvider",
    "build_context",
    "clear_registry",
    "get_provider",
    "list_providers",
    "register",
    "score_vulnerability",
]
