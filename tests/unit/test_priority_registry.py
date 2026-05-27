"""Unit tests for :mod:`libs.common.priority.registry`."""
from __future__ import annotations

from collections.abc import Iterator
from typing import ClassVar

import pytest

from libs.common.priority import (
    ClaudePriorityProvider,
    PriorityContext,
    PriorityProvider,
    PriorityResult,
    RulePriorityProvider,
    clear_registry,
    get_provider,
    list_providers,
    register,
)


@pytest.fixture
def _isolated_registry() -> Iterator[None]:
    """Isolate the registry: after the test restore the default state."""
    clear_registry()
    register(RulePriorityProvider)
    register(ClaudePriorityProvider)
    yield
    clear_registry()
    register(RulePriorityProvider)
    register(ClaudePriorityProvider)


# ---------------------------------------------------------------------------
# 15. get_provider("rule") returns a RulePriorityProvider instance.
# ---------------------------------------------------------------------------
def test_get_provider_returns_rule_instance(_isolated_registry: None) -> None:
    provider = get_provider("rule")
    assert isinstance(provider, RulePriorityProvider)


def test_get_provider_returns_fresh_instances(_isolated_registry: None) -> None:
    """Every get_provider() call yields a fresh object — providers may be stateful."""
    p1 = get_provider("rule")
    p2 = get_provider("rule")
    assert p1 is not p2


# ---------------------------------------------------------------------------
# 16. get_provider("nonexistent") -> ValueError.
# ---------------------------------------------------------------------------
def test_get_provider_unknown_raises(_isolated_registry: None) -> None:
    with pytest.raises(ValueError, match="nonexistent"):
        get_provider("nonexistent")


# ---------------------------------------------------------------------------
# 17. list_providers() includes "rule".
# ---------------------------------------------------------------------------
def test_list_providers_contains_rule(_isolated_registry: None) -> None:
    names = list_providers()
    assert "rule" in names


# ---------------------------------------------------------------------------
# 18. After register(MyProvider) — get_provider("myname") works.
# ---------------------------------------------------------------------------
class _DummyProvider(PriorityProvider):
    name: ClassVar[str] = "dummy"

    async def score(self, ctx: PriorityContext) -> PriorityResult:  # pragma: no cover
        return PriorityResult(score=1.0, factors={}, reasoning="dummy")


def test_register_then_get_provider(_isolated_registry: None) -> None:
    register(_DummyProvider)
    instance = get_provider("dummy")
    assert isinstance(instance, _DummyProvider)
    assert "dummy" in list_providers()


def test_register_idempotent_for_same_class(_isolated_registry: None) -> None:
    """A repeated registration of the same class — no-op, no failure."""
    register(_DummyProvider)
    register(_DummyProvider)
    assert "dummy" in list_providers()


def test_register_conflict_for_different_class(_isolated_registry: None) -> None:
    """Registering a different class under the same name — ValueError."""
    register(_DummyProvider)

    class _OtherDummy(PriorityProvider):
        name: ClassVar[str] = "dummy"

        async def score(self, ctx: PriorityContext) -> PriorityResult:  # pragma: no cover
            return PriorityResult(score=0.0, factors={}, reasoning="other")

    with pytest.raises(ValueError, match="dummy"):
        register(_OtherDummy)


def test_register_requires_name_attribute(_isolated_registry: None) -> None:
    """A class without 'name' cannot be registered."""

    class _Nameless(PriorityProvider):
        # name is intentionally not declared — must fail in register().
        async def score(self, ctx: PriorityContext) -> PriorityResult:  # pragma: no cover
            return PriorityResult(score=0.0, factors={}, reasoning="x")

    with pytest.raises(ValueError):
        register(_Nameless)
