"""Unit tests for :class:`ClaudePriorityProvider`.

We do not hit Anthropic over the network: we replace ``client.messages.create``
with :class:`unittest.mock.AsyncMock`. The goal of the tests is to lock in the
contract with the SDK (model, system+caching, tool_use), the response mapping
into :class:`PriorityResult`, and the handling of error cases.
"""
from __future__ import annotations

from datetime import UTC, date, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from libs.common.config import Settings
from libs.common.priority import (
    ClaudePriorityProvider,
    CvssData,
    KevData,
    PriorityContext,
    PriorityResult,
    PriorityScoringError,
)


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------
def _ctx(**overrides: Any) -> PriorityContext:
    defaults: dict[str, Any] = {
        "vuln_id": "CVE-2026-9000",
        "aliases": ["GHSA-aaaa-bbbb-cccc"],
        "summary": "Demo vulnerability for testing",
        "modified_at": datetime(2026, 5, 20, 12, 0, tzinfo=UTC),
        "published_at": datetime(2026, 5, 1, 12, 0, tzinfo=UTC),
        "cvss_scores": [
            CvssData(version="3.1", base_score=7.5, base_severity="HIGH", vector="AV:N"),
        ],
        "kev": KevData(date_added=date(2026, 5, 10), ransomware_use=True),
        "exploit_count": 3,
        "has_public_poc": True,
    }
    defaults.update(overrides)
    return PriorityContext(**defaults)


def _tool_use_block(
    *,
    score: float,
    factors: dict[str, Any] | None = None,
    reasoning: str = "Because reasons.",
    name: str = "submit_score",
) -> SimpleNamespace:
    """Mimics ``ToolUseBlock`` from the anthropic SDK (only the attributes matter to us)."""
    return SimpleNamespace(
        type="tool_use",
        name=name,
        id="toolu_dummy",
        input={
            "score": score,
            "factors": factors if factors is not None else {"kev": True},
            "reasoning": reasoning,
        },
    )


def _text_block(text: str = "I refuse.") -> SimpleNamespace:
    return SimpleNamespace(type="text", text=text)


def _make_client(content_blocks: list[SimpleNamespace]) -> MagicMock:
    """Build a MagicMock AsyncAnthropic client with a prepared messages.create."""
    response = SimpleNamespace(content=content_blocks, stop_reason="tool_use")
    client = MagicMock()
    client.messages = MagicMock()
    client.messages.create = AsyncMock(return_value=response)
    client.close = AsyncMock()
    return client


# ---------------------------------------------------------------------------
# 1. Constructor without api_key and without client -> ValueError.
# ---------------------------------------------------------------------------
def test_constructor_requires_api_key_or_client() -> None:
    with pytest.raises(ValueError, match="api_key"):
        ClaudePriorityProvider(api_key=None, client=None)


# ---------------------------------------------------------------------------
# 2. Constructor with api_key — succeeds.
# ---------------------------------------------------------------------------
def test_constructor_with_api_key_succeeds() -> None:
    provider = ClaudePriorityProvider(api_key="sk-test")
    assert provider.name == "claude"
    assert provider._client is not None  # AsyncAnthropic was created


def test_constructor_with_client_does_not_require_api_key() -> None:
    client = _make_client([_tool_use_block(score=5.0)])
    provider = ClaudePriorityProvider(client=client)
    assert provider._client is client


# ---------------------------------------------------------------------------
# 3. score() calls messages.create with the right parameters.
# ---------------------------------------------------------------------------
async def test_score_calls_anthropic_with_caching_and_tool() -> None:
    client = _make_client([_tool_use_block(score=8.5)])
    provider = ClaudePriorityProvider(client=client)

    await provider.score(_ctx())

    client.messages.create.assert_awaited_once()
    kwargs = client.messages.create.await_args.kwargs

    assert kwargs["model"] == "claude-opus-4-7"
    assert kwargs["max_tokens"] == ClaudePriorityProvider.MAX_TOKENS
    assert kwargs["temperature"] == ClaudePriorityProvider.TEMPERATURE

    # system — a list of blocks with cache_control: ephemeral.
    system = kwargs["system"]
    assert isinstance(system, list)
    assert system[0]["type"] == "text"
    assert system[0]["cache_control"] == {"type": "ephemeral"}
    assert "security analyst" in system[0]["text"]

    # messages — a single user block.
    messages = kwargs["messages"]
    assert len(messages) == 1
    assert messages[0]["role"] == "user"
    assert "CVE-2026-9000" in messages[0]["content"]

    # tools and tool_choice.
    assert kwargs["tools"] == [ClaudePriorityProvider.SCORE_TOOL]
    assert kwargs["tool_choice"] == {"type": "tool", "name": "submit_score"}


# ---------------------------------------------------------------------------
# 4. Tool_use response -> PriorityResult with the right fields.
# ---------------------------------------------------------------------------
async def test_score_returns_priority_result_from_tool_use() -> None:
    client = _make_client(
        [
            _tool_use_block(
                score=8.5,
                factors={"kev_known_exploited": True, "exploit_count": 3},
                reasoning="KEV listed with active ransomware use; multiple public exploits.",
            )
        ]
    )
    provider = ClaudePriorityProvider(client=client)

    result = await provider.score(_ctx())

    assert isinstance(result, PriorityResult)
    assert result.score == 8.5
    assert result.factors["kev_known_exploited"] is True
    assert result.factors["exploit_count"] == 3.0
    assert result.factors["model"] == "claude-opus-4-7"
    assert "ransomware" in result.reasoning.lower()


# ---------------------------------------------------------------------------
# 5. Score outside [0..10] -> clamp.
# ---------------------------------------------------------------------------
async def test_score_clamps_to_upper_bound() -> None:
    client = _make_client([_tool_use_block(score=15.0)])
    provider = ClaudePriorityProvider(client=client)

    result = await provider.score(_ctx())

    assert result.score == 10.0
    assert result.factors["clamped"] is True
    assert result.factors["raw_score"] == 15.0


async def test_score_clamps_to_lower_bound() -> None:
    client = _make_client([_tool_use_block(score=-3.0)])
    provider = ClaudePriorityProvider(client=client)

    result = await provider.score(_ctx())

    assert result.score == 0.0
    assert result.factors["clamped"] is True


async def test_score_in_range_is_not_marked_clamped() -> None:
    client = _make_client([_tool_use_block(score=6.4)])
    provider = ClaudePriorityProvider(client=client)

    result = await provider.score(_ctx())

    assert result.score == 6.4
    assert result.factors["clamped"] is False


# ---------------------------------------------------------------------------
# 6. The model did not call the tool -> PriorityScoringError.
# ---------------------------------------------------------------------------
async def test_score_raises_when_no_tool_use_block() -> None:
    client = _make_client([_text_block("Sorry I cannot help.")])
    provider = ClaudePriorityProvider(client=client)

    with pytest.raises(PriorityScoringError, match="tool_use"):
        await provider.score(_ctx())


async def test_score_raises_on_empty_content() -> None:
    client = _make_client([])
    provider = ClaudePriorityProvider(client=client)

    with pytest.raises(PriorityScoringError):
        await provider.score(_ctx())


async def test_score_raises_when_score_field_not_numeric() -> None:
    block = SimpleNamespace(
        type="tool_use",
        name="submit_score",
        id="toolu_x",
        input={"score": "high", "factors": {}, "reasoning": "x"},
    )
    client = _make_client([block])
    provider = ClaudePriorityProvider(client=client)

    with pytest.raises(PriorityScoringError, match="non-numeric"):
        await provider.score(_ctx())


# ---------------------------------------------------------------------------
# 7. _build_user_message contains the key substrings.
# ---------------------------------------------------------------------------
def test_build_user_message_contains_key_signals() -> None:
    ctx = _ctx()
    message = ClaudePriorityProvider._build_user_message(ctx)

    # ID, aliases, summary
    assert "CVE-2026-9000" in message
    assert "GHSA-aaaa-bbbb-cccc" in message
    assert "Demo vulnerability" in message

    # CVSS — version and base score must be visible.
    assert "v3.1" in message
    assert "7.5" in message
    assert "HIGH" in message

    # KEV
    assert "KEV" in message
    assert "ransomware_use=true" in message
    assert "2026-05-10" in message

    # Exploit / PoC / dates
    assert "Exploit-DB exploit count: 3" in message
    assert "Public PoC available: true" in message
    assert "2026-05-20" in message


def test_build_user_message_handles_minimal_context() -> None:
    ctx = PriorityContext(
        vuln_id="CVE-2026-0001",
        aliases=[],
        summary=None,
        modified_at=datetime(2026, 1, 1, tzinfo=UTC),
        published_at=None,
    )
    message = ClaudePriorityProvider._build_user_message(ctx)

    assert "CVE-2026-0001" in message
    assert "CVSS scores: none available" in message
    assert "CISA KEV: not listed" in message
    assert "Exploit-DB exploit count: 0" in message
    assert "Public PoC available: false" in message


# ---------------------------------------------------------------------------
# 8. from_settings: with key -> instance; without key -> ValueError.
# ---------------------------------------------------------------------------
def _settings_with(api_key: str | None) -> Settings:
    return Settings(
        database_url="postgresql+asyncpg://test:test@localhost:5432/test",
        redis_url="redis://localhost:6379/0",
        anthropic_api_key=api_key,
        priority_provider="rule",  # claude+missing-key fails via a separate validator
    )


def test_from_settings_without_key_raises() -> None:
    settings = _settings_with(api_key=None)
    with pytest.raises(ValueError, match="ANTHROPIC_API_KEY"):
        ClaudePriorityProvider.from_settings(settings)


def test_from_settings_with_key_returns_instance() -> None:
    settings = _settings_with(api_key="sk-real")
    provider = ClaudePriorityProvider.from_settings(settings)
    assert isinstance(provider, ClaudePriorityProvider)


# ---------------------------------------------------------------------------
# 9. close() closes the client's HTTP resources.
# ---------------------------------------------------------------------------
async def test_close_invokes_client_close() -> None:
    client = _make_client([_tool_use_block(score=5.0)])
    provider = ClaudePriorityProvider(client=client)
    await provider.close()
    client.close.assert_awaited_once()
