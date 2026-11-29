"""Application configuration loaded from environment variables."""

from functools import lru_cache
import json
from typing import Annotated, Any, Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for the VibeGuard FastAPI backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_name: str = "VibeGuard API"
    app_version: str = "0.1.0"
    app_env: Literal["development", "staging", "production"] = "development"
    debug: bool = False
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    # CORS
    cors_allowed_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:3004",
            "http://127.0.0.1:3004",
        ]
    )

    # Supabase PostgreSQL (optional in Phase 1; required starting Phase 2)
    supabase_url: str | None = None
    supabase_anon_key: str | None = None
    supabase_service_role_key: str | None = None
    run_supabase_integration_tests: bool = False

    # Repository ingestion & scan safety limits (enforced starting Phase 3)
    max_zip_download_size_mb: int = Field(default=100, ge=1, le=500)
    max_extracted_size_mb: int = Field(default=100, ge=1, le=1000)
    max_archive_entries: int = Field(default=5000, ge=1, le=50000)
    max_scanned_file_size_kb: int = Field(default=1024, ge=1, le=51200)
    network_timeout_seconds: int = Field(default=30, ge=1, le=300)
    ingestion_deadline_seconds: int = Field(default=90, ge=1, le=600)
    max_concurrent_downloads: int = Field(default=2, ge=1, le=20)
    http_trust_env: bool = False
    github_token: str | None = None
    run_github_integration_tests: bool = False

    # Scanner orchestration & safety limits (enforced starting Phase 4)
    scanner_timeout_seconds: int = Field(default=30, ge=1, le=300)
    scan_pipeline_deadline_seconds: int = Field(default=120, ge=1, le=900)
    max_concurrent_scanners: int = Field(default=2, ge=1, le=10)
    max_findings_per_scanner: int = Field(default=500, ge=1, le=10000)
    max_total_findings: int = Field(default=2000, ge=1, le=50000)
    scan_timeout_seconds: int = Field(default=60, ge=1, le=600)

    # Trust scoring policy configuration (enforced starting Phase 5)
    scoring_version: str = Field(default="vibeguard-v1.0", min_length=1)
    score_weight_critical: int = Field(default=25, ge=1, le=100)
    score_weight_high: int = Field(default=15, ge=1, le=100)
    score_weight_medium: int = Field(default=7, ge=1, le=100)
    score_weight_low: int = Field(default=2, ge=1, le=100)
    score_cap_fake_package: int = Field(default=40, ge=0, le=100)
    score_cap_typosquat: int = Field(default=30, ge=0, le=100)
    score_cap_known_vuln: int = Field(default=50, ge=0, le=100)
    score_cap_secret: int = Field(default=50, ge=0, le=100)
    score_cap_insecure_pattern: int = Field(default=40, ge=0, le=100)
    score_cap_hidden_char: int = Field(default=25, ge=0, le=100)
    score_cap_ai_config: int = Field(default=35, ge=0, le=100)

    # Package scanner limits (enforced starting Phase 6A)
    package_scanner_max_dependencies: int = Field(default=200, ge=1, le=5000)
    package_scanner_max_requests: int = Field(default=100, ge=1, le=2000)
    package_scanner_max_response_bytes: int = Field(default=2097152, ge=1024, le=20971520)
    package_scanner_max_include_depth: int = Field(default=5, ge=1, le=20)
    package_scanner_typosquat_threshold: float = Field(default=85.0, ge=50.0, le=100.0)
    package_scanner_http_retries: int = Field(default=1, ge=0, le=5)
    run_package_registry_live_tests: bool = False

    # Static security scanner limits (enforced starting Phase 6B)
    static_scanner_max_line_length: int = Field(default=16384, ge=256, le=262144)
    static_scanner_max_ast_nodes: int = Field(default=50000, ge=100, le=500000)
    static_scanner_max_ast_depth: int = Field(default=200, ge=20, le=1000)
    static_scanner_ai_multiline_window: int = Field(default=4, ge=1, le=20)
    custom_ai_config_names: Annotated[list[str], NoDecode] = Field(default_factory=list)

    # AI intelligence integration (enforced starting Phase 7A)
    llm_provider: Literal["disabled", "gemini"] = "disabled"
    llm_api_key: str | None = None
    llm_model: str | None = None
    llm_timeout_seconds: int = Field(default=30, ge=1, le=300)
    ai_total_deadline_seconds: int = Field(default=45, ge=1, le=300)
    ai_max_findings_per_scan: int = Field(default=25, ge=0, le=200)
    ai_max_concurrent_requests: int = Field(default=3, ge=1, le=10)
    ai_max_input_chars: int = Field(default=800, ge=100, le=8000)
    ai_max_output_tokens: int = Field(default=700, ge=64, le=4096)
    ai_max_response_bytes: int = Field(default=65536, ge=1024, le=1048576)
    ai_http_retries: int = Field(default=1, ge=0, le=3)
    ai_max_requests_per_scan: int = Field(default=35, ge=1, le=500)
    ai_allow_external_enrichment: bool = False
    run_llm_live_tests: bool = False

    # Authentication & Supabase JWT verification (enforced starting Phase 7C)
    auth_jwks_url: str | None = None
    auth_jwt_issuer: str | None = None
    auth_jwt_audience: str = Field(default="authenticated", min_length=1)
    supabase_jwt_secret: str | None = None
    auth_jwks_cache_ttl_seconds: int = Field(default=300, ge=30, le=86400)
    auth_jwks_refresh_cooldown_seconds: int = Field(default=30, ge=1, le=600)
    auth_jwks_timeout_seconds: int = Field(default=5, ge=1, le=30)
    auth_jwks_max_response_bytes: int = Field(default=65536, ge=1024, le=1048576)
    auth_clock_skew_seconds: int = Field(default=30, ge=0, le=300)
    auth_max_jwt_bytes: int = Field(default=8192, ge=512, le=32768)

    # Bounded job manager, history & playground (enforced starting Phase 7C)
    max_queued_jobs: int = Field(default=20, ge=1, le=500)
    max_concurrent_scans: int = Field(default=2, ge=1, le=10)
    max_concurrent_scans_per_user: int = Field(default=1, ge=1, le=10)
    max_scan_execution_seconds: int = Field(default=180, ge=30, le=1800)
    recover_stale_jobs_on_startup: bool = False
    stale_scan_timeout_seconds: int = Field(default=300, ge=60, le=86400)
    history_default_limit: int = Field(default=20, ge=1, le=50)
    history_max_limit: int = Field(default=50, ge=1, le=100)
    history_max_offset: int = Field(default=1000, ge=0, le=10000)
    playground_max_code_bytes: int = Field(default=16384, ge=256, le=65536)
    playground_max_concurrent_requests: int = Field(default=4, ge=1, le=32)
    playground_execution_timeout_seconds: int = Field(default=45, ge=5, le=180)

    # API rate limiting & request guards (enforced starting Phase 7C)
    rate_limit_scan_per_minute: int = Field(default=5, ge=1, le=500)
    rate_limit_playground_per_minute: int = Field(default=15, ge=1, le=500)
    rate_limit_read_per_minute: int = Field(default=60, ge=1, le=2000)
    rate_limit_pre_auth_per_minute: int = Field(default=120, ge=1, le=5000)
    rate_limit_max_entries: int = Field(default=2048, ge=64, le=50000)
    max_request_body_bytes: int = Field(default=65536, ge=1024, le=1048576)
    trust_proxy_headers: bool = False

    @field_validator(
        "supabase_url",
        "supabase_anon_key",
        "supabase_service_role_key",
        "github_token",
        "llm_api_key",
        "llm_model",
        "auth_jwks_url",
        "auth_jwt_issuer",
        "supabase_jwt_secret",
        mode="before",
    )
    @classmethod
    def _empty_str_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("cors_allowed_origins", mode="before")
    @classmethod
    def _parse_cors_origins(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return []
            if raw.startswith("["):
                parsed = json.loads(raw)
                if not isinstance(parsed, list):
                    raise ValueError("CORS_ALLOWED_ORIGINS JSON must be a list of origins.")
                return [str(item).strip().rstrip("/") for item in parsed if str(item).strip()]
            return [origin.strip().rstrip("/") for origin in raw.split(",") if origin.strip()]
        if isinstance(value, (list, tuple)):
            return [str(origin).strip().rstrip("/") for origin in value if str(origin).strip()]
        raise ValueError("Invalid CORS_ALLOWED_ORIGINS format.")

    @field_validator("custom_ai_config_names", mode="before")
    @classmethod
    def _parse_custom_ai_config_names(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return []
            if raw.startswith("["):
                parsed = json.loads(raw)
                if not isinstance(parsed, list):
                    raise ValueError("CUSTOM_AI_CONFIG_NAMES JSON must be a list.")
                return [str(item).strip() for item in parsed if str(item).strip()]
            return [item.strip() for item in raw.split(",") if item.strip()]
        if isinstance(value, (list, tuple)):
            return [str(item).strip() for item in value if str(item).strip()]
        raise ValueError("Invalid CUSTOM_AI_CONFIG_NAMES format.")

    @model_validator(mode="after")
    def _validate_security_posture(self) -> "Settings":
        if self.app_env == "production" and "*" in self.cors_allowed_origins:
            raise ValueError("Wildcard '*' CORS origin is forbidden in production.")
        if self.app_env == "production" and self.debug:
            raise ValueError("DEBUG must be false in production.")
        if not (
            self.score_weight_critical
            > self.score_weight_high
            > self.score_weight_medium
            > self.score_weight_low
            > 0
        ):
            raise ValueError(
                "Scoring severity weights must be positive and strictly ordered: "
                "critical > high > medium > low."
            )
        return self

    @property
    def supabase_configured(self) -> bool:
        """Return True when server-side Supabase credentials are populated."""
        return bool(self.supabase_url and self.supabase_service_role_key)

    @property
    def resolved_auth_jwks_url(self) -> str | None:
        """Return trusted HTTPS JWKS URL configured explicitly or derived from supabase_url."""
        if self.auth_jwks_url:
            return self.auth_jwks_url.strip()
        if self.supabase_url:
            return f"{self.supabase_url.strip().rstrip('/')}/auth/v1/.well-known/jwks.json"
        return None

    @property
    def resolved_auth_jwt_issuer(self) -> str | None:
        """Return expected JWT issuer configured explicitly or derived from supabase_url."""
        if self.auth_jwt_issuer:
            return self.auth_jwt_issuer.strip()
        if self.supabase_url:
            return f"{self.supabase_url.strip().rstrip('/')}/auth/v1"
        return None


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
