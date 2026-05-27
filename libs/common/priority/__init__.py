"""Priority package: the PriorityProvider contract and built-in implementations.

Importing the package automatically registers :class:`RulePriorityProvider`
in :mod:`libs.common.priority.registry`. Registration is lazy — the class
*type* is stored, an instance is created via
:meth:`PriorityProvider.from_settings` only on a :func:`get_provider` call.
"""
from __future__ import annotations

from libs.common.priority.base import (
    CvssData,
    KevData,
    PriorityContext,
    PriorityProvider,
    PriorityResult,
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

__all__ = [
    "CvssData",
    "KevData",
    "PriorityContext",
    "PriorityProvider",
    "PriorityResult",
    "PriorityVulnNotFoundError",
    "RulePriorityProvider",
    "build_context",
    "clear_registry",
    "get_provider",
    "list_providers",
    "register",
    "score_vulnerability",
]
