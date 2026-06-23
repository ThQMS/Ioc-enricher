"""Application configuration loaded from environment / .env via pydantic-settings."""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration.

    Environment variables are read without a prefix (e.g. ``VIRUSTOTAL_API_KEY``,
    ``DB_PATH``). A local ``.env`` file is loaded automatically when present.
    History and cache live in separate SQLite files (``DB_PATH`` /
    ``CACHE_DB_PATH``).
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- API keys (all optional; missing keys disable the corresponding source) ---
    virustotal_api_key: str | None = None
    abuseipdb_api_key: str | None = None
    shodan_api_key: str | None = None
    ipinfo_token: str | None = None

    # --- Storage (separate files for history and cache) ---
    db_path: str = "~/.ioc-enricher/history.db"
    cache_db_path: str = "~/.ioc-enricher/cache.db"

    # --- Cache ---
    cache_ttl_seconds: int = Field(default=86_400, ge=0)

    # --- HTTP ---
    http_timeout_seconds: float = Field(default=20.0, gt=0)

    # --- Logging ---
    log_level: str = "INFO"


def load_settings() -> Settings:
    """Build a :class:`Settings` instance from the current environment."""
    return Settings()
