from pathlib import Path
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
BACKEND_ROOT = Path(__file__).resolve().parents[2]
DEV_DEFAULT_TOKEN = "rtr-dev-ingest-token-2026"
DEV_DEFAULT_SESSION_SECRET = "rtr-dev-session-secret-key-2026"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(str(PROJECT_ROOT / ".env"), str(BACKEND_ROOT / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    rtr_env: str = "development"
    rtr_host: str = "127.0.0.1"
    rtr_port: int = 8000
    rtr_database_url: str = f"sqlite:///{(BACKEND_ROOT / 'red_team_recon.db').as_posix()}"
    rtr_ingestion_token: str = DEV_DEFAULT_TOKEN
    rtr_session_secret: str = DEV_DEFAULT_SESSION_SECRET
    rtr_require_auth: bool = False
    rtr_cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Optional External / Local OpenAI-Compatible AI Provider Settings
    ai_enabled: bool = False
    ai_provider: str = ""
    ai_base_url: str = ""
    ai_api_key: str = ""
    ai_model: str = ""
    ai_timeout_seconds: int = 30
    ai_max_output_tokens: int = 1200

    @model_validator(mode="after")
    def validate_security_settings(self) -> "Settings":
        env = self.rtr_env.strip().lower()
        if env != "development":
            if not self.rtr_ingestion_token or self.rtr_ingestion_token == DEV_DEFAULT_TOKEN:
                raise ValueError(
                    "Outside 'development' mode, RTR_INGESTION_TOKEN must be explicitly configured "
                    "with a non-default secret."
                )
            if len(self.rtr_ingestion_token) < 16:
                raise ValueError(
                    "Outside 'development' mode, RTR_INGESTION_TOKEN must be at least 16 characters."
                )
            if self.rtr_require_auth and (
                not self.rtr_session_secret or self.rtr_session_secret == DEV_DEFAULT_SESSION_SECRET
            ):
                raise ValueError(
                    "With authentication enforced outside development, RTR_SESSION_SECRET must be non-default."
                )
        return self

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.rtr_cors_origins.split(",") if o.strip()]

    @property
    def reference_dir(self) -> Path:
        return PROJECT_ROOT / "data" / "reference"

    @property
    def policies_dir(self) -> Path:
        return PROJECT_ROOT / "data" / "policies"

    def validate_production_profile(self) -> list[str]:
        """Return list of production hardening violations (empty if safe for prod)."""
        violations: list[str] = []
        if self.rtr_env.strip().lower() == "production":
            if not self.rtr_require_auth:
                violations.append("RTR_REQUIRE_AUTH must be true in production")
            if self.rtr_ingestion_token == DEV_DEFAULT_TOKEN or len(self.rtr_ingestion_token) < 16:
                violations.append("RTR_INGESTION_TOKEN uses insecure or short default")
            if self.rtr_session_secret == DEV_DEFAULT_SESSION_SECRET or len(self.rtr_session_secret) < 16:
                violations.append("RTR_SESSION_SECRET uses insecure or short default")
            if "*" in self.rtr_cors_origins:
                violations.append("RTR_CORS_ORIGINS wildcard '*' is forbidden in production")
        return violations


settings = Settings()
