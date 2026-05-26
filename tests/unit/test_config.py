"""Unit tests for libs.common.config."""
from __future__ import annotations

import pytest
from pydantic import ValidationError


@pytest.fixture(autouse=True)
def _clear_settings_cache():
    """Reset lru_cache on get_settings before and after each test."""
    try:
        from libs.common.config import get_settings
    except Exception:
        yield
        return
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


# ---------------------------------------------------------------------------
# 1. Required fields are loaded from env.
# ---------------------------------------------------------------------------
def test_required_fields_loaded_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:p@db:5432/x")
    monkeypatch.setenv("REDIS_URL", "redis://r:6379/1")

    from libs.common.config import Settings

    s = Settings(_env_file=None)
    assert s.database_url == "postgresql+asyncpg://u:p@db:5432/x"
    assert s.redis_url == "redis://r:6379/1"


# ---------------------------------------------------------------------------
# 2. Missing DATABASE_URL -> ValidationError.
# ---------------------------------------------------------------------------
def test_missing_database_url_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)

    from libs.common.config import Settings

    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_missing_redis_url_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("REDIS_URL", raising=False)

    from libs.common.config import Settings

    with pytest.raises(ValidationError):
        Settings(_env_file=None)


# ---------------------------------------------------------------------------
# 3. Default values when env is missing (besides required ones).
# ---------------------------------------------------------------------------
def test_defaults_when_optional_env_missing() -> None:
    from libs.common.config import Settings

    s = Settings(_env_file=None)
    assert s.nvd_api_key is None
    assert s.github_token is None
    assert s.anthropic_api_key is None
    assert s.priority_provider == "rule"
    assert s.collector_url == "http://collector:8000"
    assert s.enrichment_url == "http://enrichment:8000"
    assert s.priority_url == "http://priority:8000"
    assert s.exposure_url == "http://exposure:8000"
    assert s.log_level == "INFO"
    assert s.environment == "development"


# ---------------------------------------------------------------------------
# 4. Invalid priority_provider -> ValidationError.
# ---------------------------------------------------------------------------
def test_invalid_priority_provider_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIORITY_PROVIDER", "xyz")

    from libs.common.config import Settings

    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_invalid_log_level_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOG_LEVEL", "TRACE")

    from libs.common.config import Settings

    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_invalid_environment_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENVIRONMENT", "qa")

    from libs.common.config import Settings

    with pytest.raises(ValidationError):
        Settings(_env_file=None)


# ---------------------------------------------------------------------------
# 5. priority_provider=claude without a key -> ValueError/ValidationError.
# ---------------------------------------------------------------------------
def test_claude_provider_without_api_key_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIORITY_PROVIDER", "claude")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

    from libs.common.config import Settings

    with pytest.raises((ValueError, ValidationError)):
        Settings(_env_file=None)


# ---------------------------------------------------------------------------
# 6. priority_provider=claude with a key -> success.
# ---------------------------------------------------------------------------
def test_claude_provider_with_api_key_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIORITY_PROVIDER", "claude")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-xxx")

    from libs.common.config import Settings

    s = Settings(_env_file=None)
    assert s.priority_provider == "claude"
    assert s.anthropic_api_key == "sk-ant-xxx"
    # If a claude_enabled property exists — it must be True.
    if hasattr(s, "claude_enabled"):
        assert s.claude_enabled is True


# ---------------------------------------------------------------------------
# 7. get_settings() is cached.
# ---------------------------------------------------------------------------
def test_get_settings_is_cached() -> None:
    from libs.common.config import get_settings

    s1 = get_settings()
    s2 = get_settings()
    assert s1 is s2


def test_get_settings_cache_can_be_cleared(monkeypatch: pytest.MonkeyPatch) -> None:
    from libs.common.config import get_settings

    s1 = get_settings()
    get_settings.cache_clear()
    monkeypatch.setenv("LOG_LEVEL", "DEBUG")
    s2 = get_settings()
    assert s1 is not s2
    assert s2.log_level == "DEBUG"


# ---------------------------------------------------------------------------
# Additionally: extra=ignore — extra variables do not break validation.
# ---------------------------------------------------------------------------
def test_extra_env_vars_are_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOME_RANDOM_VAR", "boom")

    from libs.common.config import Settings

    s = Settings(_env_file=None)
    assert not hasattr(s, "some_random_var")
