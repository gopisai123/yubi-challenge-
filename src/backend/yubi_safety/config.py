"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for Yubi Safety Intelligence."""

    app_name: str = "Yubi Safety Intelligence"
    app_version: str = "1.0.0"
    api_prefix: str = "/api/v1"
    database_url: str = "sqlite:///./yubi_safety.db"
    contextual_mode: str = "heuristic"
    max_turns_per_call: int = 500
    max_turn_chars: int = 20000
    rule_timeout_ms: float = 250.0
    max_request_body_bytes: int = Field(default=12 * 1024 * 1024, ge=1024, le=64 * 1024 * 1024)
    api_token: SecretStr | None = None
    retention_days: int | None = Field(default=None, ge=1)
    seed_on_startup: bool = True
    log_level: str = "INFO"
    frontend_dist_dir: str | None = None

    model_config = SettingsConfigDict(
        env_prefix="YUBI_",
        env_file=".env",
        extra="ignore",
    )

    @field_validator("api_token")
    @classmethod
    def validate_api_token(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and len(value.get_secret_value()) < 32:
            raise ValueError("YUBI_API_TOKEN must contain at least 32 characters")
        return value

    @property
    def data_dir(self) -> Path:
        """Locate the repository data directory."""
        return Path(__file__).resolve().parents[3] / "data"

    @property
    def resolved_frontend_dist(self) -> Path:
        """Locate the compiled frontend dist directory."""
        if self.frontend_dist_dir:
            return Path(self.frontend_dist_dir)
        return Path(__file__).resolve().parents[3] / "src" / "frontend" / "dist"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
