from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Autonomous SOC"

    database_url: str = "sqlite:///./soc.db"

    ai_provider: Literal["groq", "ollama", "none"] = "groq"
    ai_model: str | None = Field(default=None, max_length=128)
    ai_timeout_seconds: int = Field(default=12, ge=1, le=30)
    groq_api_key: str = Field(default="", repr=False)

    slm_enabled: bool = True
    slm_timeout_seconds: int = Field(default=20, ge=1, le=60)
    slm_max_sequence_length: int = Field(default=256, ge=64, le=512)
    slm_benign_score_threshold: float = Field(default=0.72, ge=0, le=1)
    slm_benign_margin_threshold: float = Field(default=0.25, ge=0, le=1)
    slm_uncertainty_score_threshold: float = Field(default=0.20, ge=0, le=1)
    slm_uncertainty_margin_threshold: float = Field(default=0.05, ge=0, le=1)
    slm_model_dir: str = ""

    ollama_enabled: bool = False
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:3b"
    soc_admin_password_hash: str = Field(default="", repr=False)
    soc_analyst_password_hash: str = Field(default="", repr=False)
    wazuh_webhook_token: str = Field(default="", repr=False)

    cors_origins: str = (
        "http://localhost:5173,"
        "http://127.0.0.1:5173"
    )

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore"
    )

    @property
    def active_ai_model(self) -> str | None:
        if self.ai_provider == "none":
            return None
        if self.ai_model and self.ai_model.strip():
            return self.ai_model.strip()
        if self.ai_provider == "ollama":
            return self.ollama_model
        return "openai/gpt-oss-20b"

    @property
    def cors_list(self):
        return [
            origin.strip()
            for origin in self.cors_origins.split(",")
            if origin.strip()
        ]


settings = Settings()