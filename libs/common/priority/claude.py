"""AI-powered :class:`PriorityProvider` based on Anthropic Claude.

The contract is identical to the rule-based provider: input
:class:`PriorityContext`, output :class:`PriorityResult`. Internally — a single
``client.messages.create`` call to Claude in tool-use mode, which forces the
model to return structured JSON exactly per our schema.

Architectural decisions
=======================

* **Prompt caching on the system prompt.** The system message content is a
  large stable text (description of the scale, multipliers, response
  instructions). We mark it with ``cache_control={"type": "ephemeral"}`` —
  this saves tokens on every subsequent request during the cache TTL.

* **Structured output via tool_use.** We define a single tool
  ``submit_score`` with a JSON schema ``{score: number, factors: object,
  reasoning: string}`` and force its invocation via
  ``tool_choice={"type": "tool", "name": "submit_score"}``. This is more
  reliable than parsing free-form JSON from a ``text`` block, and is
  natively validated by Anthropic.

* **Defensive clamping.** If the model returns a score outside ``[0, 10]``,
  we clamp it — the UI expects strictly this scale. If the model does not
  call the tool (for example, replies with free-form text) — we raise
  :class:`PriorityScoringError`.

* **Lazy registration.** The class itself is registered in ``__init__.py``
  without instantiation — construction requires an API key from settings
  that may not be present in the test environment. Registration stores
  the *type*; the registry creates an instance via :meth:`from_settings`.
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any, ClassVar

from anthropic import AsyncAnthropic

from libs.common.priority.base import (
    PriorityContext,
    PriorityProvider,
    PriorityResult,
)

if TYPE_CHECKING:
    from libs.common.config import Settings

logger = logging.getLogger(__name__)


class PriorityScoringError(RuntimeError):
    """Claude did not return the expected tool_use response.

    Raised if ``messages.create`` returned content without a ``tool_use``
    block (for example, the model replied with text, refused the tool,
    or returned empty content).
    """


class ClaudePriorityProvider(PriorityProvider):
    """LLM-based prioritization provider on Anthropic Claude.

    Uses prompt caching on the stable part (system prompt) and tool_use
    for guaranteed structured output. The network client is created per
    instance — this lets tests substitute ``client`` directly without
    monkey-patching globals.
    """

    name: ClassVar[str] = "claude"

    MODEL: ClassVar[str] = "claude-opus-4-7"
    MAX_TOKENS: ClassVar[int] = 1024
    TEMPERATURE: ClassVar[float] = 0.2

    # ── System prompt: stable part, cached by Anthropic. ──────────────────
    SYSTEM_PROMPT: ClassVar[str] = (
        "You are a security analyst on a vulnerability analysis platform.\n"
        "\n"
        "You are given the context for a single CVE/GHSA vulnerability. Your task is "
        "to score its priority from 0 to 10 (10 = critical, must be patched immediately).\n"
        "\n"
        "Take into account:\n"
        "- CVSS base score (if available) — the primary signal of impact strength.\n"
        "- Presence in the CISA KEV catalog -> active exploitation, +1.5 to severity.\n"
        "- Known exploits / PoC in Exploit-DB -> +1 to severity.\n"
        "- Possibility of use in ransomware campaigns -> another +0.5.\n"
        "- Freshness (modified within the last 7 days) — a small bonus.\n"
        "\n"
        "Explain your decision in reasoning (3-5 sentences). Fill factors with all "
        "applied signals.\n"
        "\n"
        "IMPORTANT: always call the submit_score tool with a numeric score in the range 0..10."
    )

    # ── Tool schema for structured output. ───────────────────────────────
    SCORE_TOOL: ClassVar[dict[str, Any]] = {
        "name": "submit_score",
        "description": "Submit the priority score for this vulnerability",
        "input_schema": {
            "type": "object",
            "required": ["score", "factors", "reasoning"],
            "properties": {
                "score": {
                    "type": "number",
                    "description": "Priority score 0..10",
                    "minimum": 0,
                    "maximum": 10,
                },
                "factors": {
                    "type": "object",
                    "description": "Key factors that drove the score",
                    "additionalProperties": True,
                },
                "reasoning": {
                    "type": "string",
                    "description": "Human-readable explanation",
                },
            },
        },
    }

    def __init__(
        self,
        api_key: str | None = None,
        client: AsyncAnthropic | None = None,
    ) -> None:
        """Create the provider.

        Args:
            api_key: Anthropic key. Used only if ``client`` is not provided.
                In that case a new :class:`AsyncAnthropic` is created.
            client: an already-prepared async Anthropic client. Convenient
                in tests to substitute ``messages.create``.

        Raises:
            ValueError: if neither ``api_key`` nor ``client`` is provided —
                the provider would not be able to reach the API.
        """
        if client is None and not api_key:
            raise ValueError(
                "ClaudePriorityProvider requires either api_key or a preconfigured client"
            )
        self._client: AsyncAnthropic = client or AsyncAnthropic(api_key=api_key)

    @classmethod
    def from_settings(cls, settings: Settings) -> ClaudePriorityProvider:
        """Constructor for the registry — reads the API key from :class:`Settings`."""
        if not settings.anthropic_api_key:
            raise ValueError(
                "ANTHROPIC_API_KEY required for claude provider but is not set"
            )
        return cls(api_key=settings.anthropic_api_key)

    # ------------------------------------------------------------------
    # Public API.
    # ------------------------------------------------------------------
    async def score(self, ctx: PriorityContext) -> PriorityResult:
        """Ask Claude and return a structured :class:`PriorityResult`.

        Steps:

        1. Build the user message from the context (see :meth:`_build_user_message`).
        2. Call ``client.messages.create`` with prompt caching enabled on the
           system message and a forced choice of the ``submit_score`` tool.
        3. Extract ``input`` from the first ``tool_use`` block (if missing —
           :class:`PriorityScoringError`).
        4. Clamp the score into ``[0, 10]`` and return :class:`PriorityResult`.
        """
        user_message = self._build_user_message(ctx)

        response = await self._client.messages.create(
            model=self.MODEL,
            max_tokens=self.MAX_TOKENS,
            temperature=self.TEMPERATURE,
            system=[
                {
                    "type": "text",
                    "text": self.SYSTEM_PROMPT,
                    "cache_control": {"type": "ephemeral"},
                }
            ],
            messages=[{"role": "user", "content": user_message}],
            tools=[self.SCORE_TOOL],
            tool_choice={"type": "tool", "name": self.SCORE_TOOL["name"]},
        )

        tool_input = self._extract_tool_input(response)

        raw_score = tool_input.get("score")
        if not isinstance(raw_score, int | float):
            raise PriorityScoringError(
                f"Claude submit_score returned non-numeric score: {raw_score!r}"
            )
        clamped = max(0.0, min(10.0, float(raw_score)))

        factors_raw = tool_input.get("factors") or {}
        if not isinstance(factors_raw, dict):
            factors_raw = {}
        factors: dict[str, float | bool | str] = {}
        for key, value in factors_raw.items():
            # Keep only types serializable into our PriorityResult.factors —
            # float/bool/str/int. Complex structures (lists, dicts) are
            # dropped to avoid breaking the ``priority_scores.factors`` schema.
            if isinstance(value, bool | str):
                factors[str(key)] = value
            elif isinstance(value, int | float):
                factors[str(key)] = float(value)
        factors["raw_score"] = round(float(raw_score), 4)
        factors["clamped"] = clamped != float(raw_score)
        factors["model"] = self.MODEL

        reasoning = tool_input.get("reasoning")
        if not isinstance(reasoning, str) or not reasoning.strip():
            reasoning = "Claude returned no reasoning."

        return PriorityResult(
            score=round(clamped, 2),
            factors=factors,
            reasoning=reasoning,
        )

    async def close(self) -> None:
        """Close HTTP resources of the Anthropic client (idempotent)."""
        close = getattr(self._client, "close", None)
        if close is None:
            return
        result = close()
        # AsyncAnthropic.close is a coroutine; for test MagicMocks
        # it may be a sync no-op.
        if hasattr(result, "__await__"):
            await result

    # ------------------------------------------------------------------
    # Helpers.
    # ------------------------------------------------------------------
    @staticmethod
    def _build_user_message(ctx: PriorityContext) -> str:
        """Build a readable context description for the user message.

        The format is deliberately plain text: the model finds it easier to
        work with a compact bulleted list than with deeply nested JSON. All
        important signals (CVSS list, KEV metadata, exploit count, PoC flag,
        dates) are present explicitly.
        """
        lines: list[str] = []
        lines.append(f"Vulnerability ID: {ctx.vuln_id}")
        if ctx.aliases:
            lines.append("Aliases: " + ", ".join(ctx.aliases))
        if ctx.summary:
            lines.append(f"Summary: {ctx.summary}")

        if ctx.cvss_scores:
            lines.append("CVSS scores:")
            for cvss in ctx.cvss_scores:
                parts = [f"v{cvss.version}", f"base={cvss.base_score}"]
                if cvss.base_severity:
                    parts.append(f"severity={cvss.base_severity}")
                if cvss.vector:
                    parts.append(f"vector={cvss.vector}")
                lines.append("  - " + ", ".join(parts))
        else:
            lines.append("CVSS scores: none available")

        if ctx.kev is not None:
            kev_parts = [
                "present=true",
                f"date_added={ctx.kev.date_added.isoformat()}",
                f"ransomware_use={str(ctx.kev.ransomware_use).lower()}",
            ]
            if ctx.kev.due_date is not None:
                kev_parts.append(f"due_date={ctx.kev.due_date.isoformat()}")
            lines.append("CISA KEV: " + ", ".join(kev_parts))
        else:
            lines.append("CISA KEV: not listed")

        lines.append(f"Exploit-DB exploit count: {ctx.exploit_count}")
        lines.append(f"Public PoC available: {str(ctx.has_public_poc).lower()}")
        lines.append(f"Modified at: {ctx.modified_at.isoformat()}")
        if ctx.published_at is not None:
            lines.append(f"Published at: {ctx.published_at.isoformat()}")

        lines.append("")
        lines.append("Call the submit_score tool with your priority decision.")
        return "\n".join(lines)

    @staticmethod
    def _extract_tool_input(response: Any) -> dict[str, Any]:
        """Find the ``tool_use`` block and return its ``input``.

        The Anthropic SDK returns a ``Message`` with a list of content blocks.
        With ``tool_choice={"type": "tool", ...}`` the first (and often the
        only) block must be ``tool_use`` with our name. Just in case we walk
        the whole list — the model might insert a ``text`` block earlier.

        Raises:
            PriorityScoringError: if there is no suitable block.
        """
        content = getattr(response, "content", None) or []
        for block in content:
            block_type = getattr(block, "type", None)
            block_name = getattr(block, "name", None)
            block_input = getattr(block, "input", None)
            if block_type == "tool_use" and isinstance(block_input, dict):
                if block_name and block_name != ClaudePriorityProvider.SCORE_TOOL["name"]:
                    continue
                return block_input
        raise PriorityScoringError(
            "Claude response did not include a submit_score tool_use block"
        )


__all__ = ["ClaudePriorityProvider", "PriorityScoringError"]
