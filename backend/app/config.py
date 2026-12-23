"""Application configuration loaded from environment variables."""

from __future__ import annotations

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(ROOT_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database_url: str = "postgresql+asyncpg://agentsec:agentsec_dev_pw@localhost:5433/agentsec"
    database_sync_url: str = "postgresql+psycopg2://agentsec:agentsec_dev_pw@localhost:5433/agentsec"
    redis_url: str = "redis://localhost:6379/0"

    platform_master_key: str = "dev-master-key-change-in-prod-32bytes!!"
    allow_localhost_targets: bool = False
    frontend_origin: str = "http://localhost:5173"

    assessment_timeout_seconds: int = 1800
    discovery_timeout_seconds: float = 20.0

    llm_model: str = ""
    llm_api_key: str = ""
    judge_llm_model: str = ""
    judge_llm_api_key: str = ""
    enable_llm_judge: bool = True

    jwt_secret_key: str = "dev-jwt-secret-change-in-prod-32bytes!!"
    auth_required: bool = True

    artifacts_dir: Path = ROOT_DIR / "artifacts"


settings = Settings()
settings.artifacts_dir.mkdir(parents=True, exist_ok=True)
