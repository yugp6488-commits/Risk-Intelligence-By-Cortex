"""Application configuration using Pydantic Settings."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal, Self

from pydantic import AliasChoices, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEV_SECRET_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "change_me_in_production_use_32_plus_char_secret_key",
        "change_me",
        "changeme",
        "secret",
        "dev-secret",
        "development",
        "placeholder",
        "default",
        "test-secret",
    }
)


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
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://127.0.0.1:3000"],
        validation_alias=AliasChoices("CORS_ORIGINS", "ALLOWED_ORIGINS"),
    )

    # Database & cache
    database_url: str = (
        "postgresql+psycopg://cortex:cortex_dev_password@localhost:5432/cortex_db"
    )
    sql_echo: bool = False
    # Queue / cache & worker retry policy
    redis_url: str = "redis://localhost:6379/0"
    use_redis_queue: bool = False
    worker_max_retries: int = 3
    worker_retry_backoff_seconds: float = 2.0

    # Security & JWT
    secret_key: str = "CHANGE_ME_IN_PRODUCTION_USE_32_PLUS_CHAR_SECRET_KEY"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    refresh_token_expire_minutes: int = 60 * 24 * 7
    bcrypt_rounds: int = 12
    allow_public_registration: bool = Field(
        default=False,
        validation_alias=AliasChoices("ALLOW_PUBLIC_REGISTRATION", "ALLOW_SELF_REGISTRATION"),
    )
    login_rate_limit_enabled: bool = True
    login_rate_limit_max_attempts: int = 10
    login_rate_limit_window_seconds: int = 60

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

    # Ingestion & request body limits
    max_request_body_bytes: int = 2 * 1024 * 1024  # 2 MB for standard API requests
    max_ingestion_rows: int = 50_000
    max_upload_bytes: int = 25 * 1024 * 1024  # 25 MB for /api/v1/ingestions/upload
    async_ingestion_threshold_rows: int = 500

    # ML plug-in governance (disabled by default until external ML artifact is delivered)
    ml_enabled: bool = False
    ml_artifacts_dir: str = "app/ml/artifacts"
    ml_active_model_version: str | None = None
    ml_require_checksum: bool = False
    baseline_model_version: str = "baseline-weighted-v1.0"

    # LLM settings (strictly reserved for Agents 4 and 5)
    llm_enabled: bool = False
    llm_provider: Literal["none", "openai", "anthropic", "gemini"] = "none"
    llm_model: str = ""
    llm_api_key: str | None = None
    llm_timeout_seconds: float = 15.0
    llm_max_output_tokens: int = 800

    @model_validator(mode="after")
    def validate_non_dev_security(self) -> Self:
        """Fail fast on insecure settings outside development/test environments."""
        if self.environment in ("development", "test"):
            return self

        errors: list[str] = []
        key = (self.secret_key or "").strip()
        key_lower = key.lower()
        if (
            not key
            or len(key) < 32
            or key_lower in _DEV_SECRET_PLACEHOLDERS
            or "change_me" in key_lower
            or "placeholder" in key_lower
        ):
            errors.append(
                "SECRET_KEY must be set to a unique random value of at least 32 characters "
                f"when ENVIRONMENT='{self.environment}'."
            )

        if self.debug:
            errors.append(f"DEBUG must be False when ENVIRONMENT='{self.environment}'.")

        cleaned_origins = [o.strip() for o in (self.cors_origins or []) if o and o.strip()]
        if not cleaned_origins:
            errors.append(
                f"CORS_ORIGINS must not be empty when ENVIRONMENT='{self.environment}'."
            )
        elif "*" in cleaned_origins:
            errors.append(
                f"CORS_ORIGINS must not contain wildcard '*' when ENVIRONMENT='{self.environment}'."
            )

        if errors:
            raise ValueError("Insecure configuration for non-dev environment: " + " ".join(errors))
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()


settings = get_settings()
