"""Unit tests for the registration of :class:`ClaudePriorityProvider` in the registry.

The registry must support lazy instantiation: the type is registered at
package import, but the instance is created only on demand via
:func:`get_provider`. For the Claude provider this is critical — without
``ANTHROPIC_API_KEY`` its constructor fails, and the test environment
usually has no key.
"""
from __future__ import annotations

import pytest

from libs.common.config import Settings
from libs.common.priority import (
    ClaudePriorityProvider,
    get_provider,
    list_providers,
)


def _settings(api_key: str | None) -> Settings:
    return Settings(
        database_url="postgresql+asyncpg://test:test@localhost:5432/test",
        redis_url="redis://localhost:6379/0",
        anthropic_api_key=api_key,
        # Keep priority_provider="rule" so we do not trigger the
        # Settings validator that requires a key for priority_provider="claude".
        priority_provider="rule",
    )


# ---------------------------------------------------------------------------
# 9. After package import, "claude" is in the registry.
# ---------------------------------------------------------------------------
def test_claude_is_registered_on_import() -> None:
    assert "claude" in list_providers()


# ---------------------------------------------------------------------------
# 10. get_provider("claude") without a key -> ValueError.
# ---------------------------------------------------------------------------
def test_get_provider_claude_without_key_raises() -> None:
    with pytest.raises(ValueError, match="ANTHROPIC_API_KEY"):
        get_provider("claude", settings=_settings(api_key=None))


# ---------------------------------------------------------------------------
# 11. get_provider("claude") with a key -> ClaudePriorityProvider instance.
# ---------------------------------------------------------------------------
def test_get_provider_claude_with_key_returns_instance() -> None:
    provider = get_provider("claude", settings=_settings(api_key="sk-test"))
    assert isinstance(provider, ClaudePriorityProvider)
    assert provider.name == "claude"


def test_get_provider_rule_does_not_require_key() -> None:
    """The rule provider must instantiate even without anthropic_api_key."""
    provider = get_provider("rule", settings=_settings(api_key=None))
    assert provider.name == "rule"


def test_get_provider_unknown_still_raises() -> None:
    with pytest.raises(ValueError, match="nonexistent"):
        get_provider("nonexistent", settings=_settings(api_key=None))
