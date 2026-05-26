"""Configuration of the Vulnerability Analyzer platform.

All settings are read from environment variables (or from an ``.env`` file)
via ``pydantic-settings``. Access from code goes through
:func:`get_settings`, the result is cached with ``functools.lru_cache``.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PriorityProvider = Literal["rule", "claude"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR"]
Environment = Literal["development", "staging", "production"]


class Settings(BaseSettings):
    """Global application settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # ── Required ───────────────────────────────────────────────────────
    database_url: str
    redis_url: str

    # ── External APIs ──────────────────────────────────────────────────
    nvd_api_key: str | None = None
    github_token: str | None = None
    anthropic_api_key: str | None = None

    # ── Misc ───────────────────────────────────────────────────────────
    priority_provider: PriorityProvider = "rule"

    collector_url: str = "http://collector:8000"
    enrichment_url: str = "http://enrichment:8000"
    priority_url: str = "http://priority:8000"
    exposure_url: str = "http://exposure:8000"

    log_level: LogLevel = "INFO"
    environment: Environment = "development"

    # ------------------------------------------------------------------
    # Field consistency validation.
    # ------------------------------------------------------------------
    @model_validator(mode="after")
    def _check_claude_requires_api_key(self) -> Settings:
        """If the Claude provider is selected — refuse to start without an API key."""
        if self.priority_provider == "claude" and not self.anthropic_api_key:
            raise ValueError(
                "PRIORITY_PROVIDER='claude' requires ANTHROPIC_API_KEY to be set"
            )
        return self

    # ------------------------------------------------------------------
    # Convenience property — useful in the priority service and in tests.
    # ------------------------------------------------------------------
    @property
    def claude_enabled(self) -> bool:
        """True if prioritization is delegated to Claude and the key is set."""
        return self.priority_provider == "claude" and bool(self.anthropic_api_key)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a singleton instance of :class:`Settings` (lru_cache)."""
    return Settings()
