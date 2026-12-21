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
    remember_me_ttl_days: int = 14

    # Authentication & registration settings (public registration disabled by default)
    registration_enabled: bool = False
    require_email_verification: bool = True
    require_admin_approval: bool = True
    login_max_failed_attempts: int = 5
    login_lockout_minutes: int = 15
    password_reset_ttl_minutes: int = 30
    email_verification_ttl_hours: int = 24
    mfa_encryption_key: str = ""
    # Strictly forbidden in production; enables explicit local-only reset link when SMTP is absent
    local_dev_reset_preview: bool = False

    # Optional SMTP email settings (disabled by default; never hardcode credentials)
    smtp_enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from_email: str = ""
    smtp_use_tls: bool = True
    smtp_timeout_seconds: int = 10

    # Rate limits
    login_rate_limit_per_min: int = 5
    login_ip_rate_limit_per_min: int = 20
    auth_rate_limit_per_min: int = 10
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

    # Database pool budget (sized explicitly for 1 vs 2 API processes + workers)
    db_pool_size: int = 5
    db_max_overflow: int = 5
    api_instance_id: str = "api-1"

    # Optional AI Copilot configuration (external AI disabled by default)
    ai_enabled: bool = False
    ai_provider: Literal["deterministic", "ollama", "openai", "gemini"] = "deterministic"
    ai_model: str = ""
    ai_base_url: str = ""
    ai_api_key: str = ""
    ai_timeout_seconds: int = 20
    ai_connect_timeout_seconds: int = 5
    ai_queue_wait_seconds: float = 3.0
    ai_max_concurrency: int = 2
    ai_max_output_tokens: int = 900
    ai_allowed_hosts: str = "127.0.0.1,localhost,host.docker.internal"
    ai_allow_external_data: bool = False

    # Optional Google Gemini API configuration (Phase 3.8 — strictly verified_demo_only)
    gemini_enabled: bool = False
    gemini_allow_verified_demo: bool = False
    gemini_data_scope: Literal["verified_demo_only"] = "verified_demo_only"
    gemini_model: str = "gemini-3.1-flash-lite"
    gemini_api_key: str = ""
    gemini_api_key_file: str = ""
    gemini_api_revision: str = "2026-05-20"
    gemini_connect_timeout_seconds: float = 3.0
    gemini_total_timeout_seconds: float = 15.0
    gemini_max_output_tokens: int = 512
    gemini_max_request_bytes: int = 8192
    gemini_max_response_bytes: int = 131072
    gemini_max_concurrent: int = 1
    gemini_max_calls_per_run: int = 3
    gemini_max_calls_per_day: int = 20
    # Server-owned SHA-256 digests of built-in immutable demo.csv and demo.json fixtures
    gemini_trusted_fixture_digests: str = (
        "51ea5b322eb33d4a6665f209db788fb099f095fcf52586e6cbb2b4de0ccecab0,"
        "fb1cd43b27895837b57be03f8af9f9add8b955f4964aea066ce21f05e3ac61a9"
    )

    # Seed settings (credentials must be supplied via environment; never hardcoded in source)
    seed_admin_handle: str = "admin"
    seed_admin_password: str = ""
    seed_analyst_handle: str = "arun"
    seed_analyst_password: str = ""

    # Phase 4.7 optional read-only GitHub integration (credentials stay server-side only)
    github_token: str = ""
    github_webhook_secret: str = ""
    github_api_base: str = "https://api.github.com"

    @model_validator(mode="after")
    def _enforce_production_security(self) -> "Settings":
        if self.environment == "production":
            if not self.cookie_secure:
                raise ValueError("COOKIE_SECURE must be true when ENVIRONMENT=production.")
            if self.allowed_origin.startswith("http://"):
                raise ValueError("ALLOWED_ORIGIN must use HTTPS in production.")
            if self.database_url.startswith("sqlite"):
                raise ValueError("Production environment requires PostgreSQL, not SQLite.")
            if self.local_dev_reset_preview:
                raise ValueError("LOCAL_DEV_RESET_PREVIEW must be false when ENVIRONMENT=production.")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
