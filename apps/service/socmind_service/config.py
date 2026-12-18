"""Application configuration using environment variables with production safety checks."""

from functools import lru_cache
from typing import Literal

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        protected_namespaces=(),
    )

    environment: Literal["development", "test", "production"] = "development"
    database_url: str = "sqlite:///./socmind_dev.db"
    allowed_origin: str = "http://localhost:3000"
    cookie_name: str = "__Host-sid"
    cookie_secure: bool = False
    session_ttl_hours: int = 12

    # Rate limits
    login_rate_limit_per_min: int = 5
    import_rate_limit_per_min: int = 15
    ingest_rate_limit_per_min: int = 120
    ai_rate_limit_per_min: int = 20

    # Upload & ingest limits (5 MiB, 1 to 10,000 rows)
    max_upload_bytes: int = 5 * 1024 * 1024
    max_upload_rows: int = 10_000

    # Worker lease & live correlation settings
    lease_seconds: int = 120
    lease_renew_seconds: int = 30
    worker_poll_seconds: float = 1.0
    max_import_attempts: int = 3
    allowed_lateness_seconds: int = 300

    # Optional ML artifact configuration (read-only, SHA-256 verified)
    model_artifact_path: str = ""
    model_expected_sha256: str = ""

    # Optional GeoIP configuration (backend-only, offline-safe fallback)
    geoip_db_path: str = ""
    geoip_cache_ttl_hours: int = 24

    # Optional AI Copilot configuration (external AI disabled by default)
    ai_enabled: bool = False
    ai_provider: Literal["deterministic", "ollama", "openai"] = "deterministic"
    ai_model: str = ""
    ai_base_url: str = ""
    ai_api_key: str = ""
    ai_timeout_seconds: int = 20
    ai_max_output_tokens: int = 900
    ai_allow_external_data: bool = False

    # Seed settings (credentials must be supplied via environment; never hardcoded in source)
    seed_admin_handle: str = "admin"
    seed_admin_password: str = ""
    seed_analyst_handle: str = "arun"
    seed_analyst_password: str = ""

    @model_validator(mode="after")
    def _enforce_production_security(self) -> "Settings":
        if self.environment == "production":
            if not self.cookie_secure:
                raise ValueError("COOKIE_SECURE must be true when ENVIRONMENT=production.")
            if self.allowed_origin.startswith("http://"):
                raise ValueError("ALLOWED_ORIGIN must use HTTPS in production.")
            if self.database_url.startswith("sqlite"):
                raise ValueError("Production environment requires PostgreSQL, not SQLite.")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
