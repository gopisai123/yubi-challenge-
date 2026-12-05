"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for Yubi Safety Intelligence."""

    app_name: str = "Yubi Safety Intelligence"
    app_version: str = "1.0.0"
    api_prefix: str = "/api/v1"
    database_url: str = "sqlite:///./yubi_safety.db"
    contextual_mode: str = "disabled"  # disabled | heuristic
    max_turns_per_call: int = 500
    max_turn_chars: int = 20000
    rule_timeout_ms: float = 250.0
    seed_on_startup: bool = True
    log_level: str = "INFO"
    frontend_dist_dir: str | None = None

    model_config = SettingsConfigDict(
        env_prefix="YUBI_",
        env_file=".env",
        extra="ignore",
    )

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
