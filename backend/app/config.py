"""Application configuration using Pydantic Settings."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized configuration for the Cortex modular monolith."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    app_name: str = "Cortex AI Vulnerability Prioritizer"
    app_version: str = "0.1.0"
    api_v1_prefix: str = "/api/v1"
    environment: Literal["development", "staging", "production", "test"] = "development"
    debug: bool = False
    allowed_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://127.0.0.1:3000"]
    )

    # Database & cache
    database_url: str = (
        "postgresql+psycopg://cortex:cortex_dev_password@localhost:5432/cortex_db"
    )
    sql_echo: bool = False
    redis_url: str = "redis://localhost:6379/0"
    use_redis_queue: bool = False

    # Security & JWT
    secret_key: str = "CHANGE_ME_IN_PRODUCTION_USE_32_PLUS_CHAR_SECRET_KEY"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    refresh_token_expire_minutes: int = 60 * 24 * 7
    bcrypt_rounds: int = 12
    allow_self_registration: bool = True

    # Threat intelligence enrichment (external HTTP disabled by default for offline/safe dev)
    enrichment_live_http_enabled: bool = False
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_api_key: str | None = None
    cisa_kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    epss_api_url: str = "https://api.first.org/data/v1/epss"
    enrichment_timeout_seconds: float = 10.0
    enrichment_stale_after_hours: int = 72
    enrichment_max_retries: int = 2

    # Ingestion limits
    max_ingestion_rows: int = 50_000
    max_upload_bytes: int = 25 * 1024 * 1024  # 25 MB
    async_ingestion_threshold_rows: int = 500

    # ML plug-in governance (disabled by default until external ML artifact is delivered)
    ml_enabled: bool = False
    ml_artifacts_dir: str = "app/ml/artifacts"
    ml_active_model_version: str | None = None
    baseline_model_version: str = "baseline-weighted-v1.0"

    # LLM settings (strictly reserved for Agents 4 and 5)
    llm_enabled: bool = False
    llm_provider: Literal["none", "openai", "anthropic", "gemini"] = "none"
    llm_model: str = ""
    llm_api_key: str | None = None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()


settings = get_settings()
