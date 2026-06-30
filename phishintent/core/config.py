from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "PhishIntent Graph"
    storage_dir: Path = Path("./storage")
    reports_dir: Path = Path("./storage/reports")
    enable_network_enrichment: bool = True
    enable_sandbox: bool = False
    sandbox_timeout_ms: int = 12000
    google_safe_browsing_api_key: str | None = None
    urlscan_api_key: str | None = None
    neo4j_uri: str | None = None
    neo4j_user: str | None = None
    neo4j_password: str | None = None

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    def ensure_dirs(self) -> None:
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)


settings = Settings()
settings.ensure_dirs()
