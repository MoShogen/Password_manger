from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    app_name: str = "Vaultly API"
    environment: str = "development"
    database_url: str = "sqlite:///./vaultly.db"
    app_origin: str = "http://localhost:8000"
    public_base_url: str = "http://localhost:8000"
    session_cookie_name: str = "vaultly_session"
    csrf_cookie_name: str = "vaultly_csrf"
    session_ttl_hours: int = 12
    cookie_secure: bool = False
    max_vault_bytes: int = 5_000_000
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: str | None = None
    smtp_from: str | None = None
    smtp_starttls: bool = True
    @property
    def is_production(self) -> bool:
        return self.environment.lower() == "production"

@lru_cache
def get_settings() -> Settings:
    return Settings()
