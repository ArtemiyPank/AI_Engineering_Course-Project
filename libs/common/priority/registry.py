"""Registry of :class:`PriorityProvider` — select a provider at runtime by name.

Used by the priority service to pick the implementation based on the value
of ``Settings.priority_provider``. The registry is process-local and does
not support hot replacement — providers are registered on import of the
:mod:`libs.common.priority` package.

API
===

* :func:`register` — add a provider class. Re-registration of the same
  name with the same class is a no-op; with a different class — ``ValueError``
  (protection against accidental name collisions).
* :func:`get_provider` — get a provider instance by name. ``ValueError``
  if the provider is not registered.
* :func:`list_providers` — list of registered names.
* :func:`clear_registry` — clear the registry (needed in tests).
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from libs.common.priority.base import PriorityProvider

if TYPE_CHECKING:
    from libs.common.config import Settings

_REGISTRY: dict[str, type[PriorityProvider]] = {}


def register(provider_cls: type[PriorityProvider]) -> None:
    """Register a provider class.

    The name is taken from ``provider_cls.name``. ``ValueError`` if
    ``name`` is empty or already taken by another class.
    """
    name = getattr(provider_cls, "name", None)
    if not name or not isinstance(name, str):
        raise ValueError(
            f"PriorityProvider {provider_cls!r} must declare a non-empty 'name' attribute"
        )

    existing = _REGISTRY.get(name)
    if existing is provider_cls:
        return
    if existing is not None:
        raise ValueError(
            f"PriorityProvider name {name!r} is already registered to {existing!r}"
        )
    _REGISTRY[name] = provider_cls


def get_provider(name: str, settings: Settings | None = None) -> PriorityProvider:
    """Create a provider instance by name.

    Each call returns a fresh instance — providers may hold state (for
    example, an HTTP client in the Claude provider) and must not be shared
    between independent calls without explicit intent.

    Instantiation is delegated to ``cls.from_settings(settings)`` — this
    lets providers requiring external secrets (API keys) read them from
    the config without hardcoding. If ``settings`` is not provided, we use
    the global :func:`libs.common.config.get_settings`.
    """
    cls = _REGISTRY.get(name)
    if cls is None:
        available = ", ".join(sorted(_REGISTRY)) or "<none>"
        raise ValueError(
            f"PriorityProvider {name!r} is not registered. Available: {available}"
        )
    if settings is None:
        # Import lazily — get_settings() reads .env and is heavier than we
        # want at module level. Also this lets registry tests get by
        # without a real Settings, if from_settings ignores the argument
        # (as in RulePriorityProvider).
        from libs.common.config import get_settings

        settings = get_settings()
    return cls.from_settings(settings)


def list_providers() -> list[str]:
    """Return a sorted list of registered provider names."""
    return sorted(_REGISTRY)


def clear_registry() -> None:
    """Clear the registry. Used in tests for isolation."""
    _REGISTRY.clear()


__all__ = [
    "clear_registry",
    "get_provider",
    "list_providers",
    "register",
]
