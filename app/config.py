from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "BreachAlert API"
    env: str = "development"  # "development" | "production"
    hibp_api_key: str = ""
    hibp_base_url: str = "https://haveibeenpwned.com/api/v3"
    hibp_user_agent: str = "BreachAlert/1.0 (saisharvesh052007-jpg)"
    redis_url: str = ""
    cors_origins: str = "http://127.0.0.1:8000,http://localhost:8000"
    verification_token_ttl_minutes: int = 30

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()