from pathlib import Path
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    app_name: str = "ShieldAI"
    host: str = "0.0.0.0"
    port: int = 8000
    log_level: str = "info"

    llm_backend_url: str = "http://localhost:11434/v1"
    llm_model_name: str = "llama3.1:8b"
    llm_api_key: str = "ollama"

    database_url: str = "sqlite+aiosqlite:///./shieldai.db"

    pii_vault_key: str = ""

    safety_classifier_model: str = "distilbert-base-uncased"

    policy_config_path: str = "config/default_policy.yaml"

    class Config:
        env_file = ".env"
        env_prefix = "SHIELD_"


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
        import logging
        logging.getLogger("shieldai.config").info(
            "LLM backend: %s model=%s", _settings.llm_backend_url, _settings.llm_model_name
        )
    return _settings


def get_project_root() -> Path:
    return Path(__file__).parent.parent
