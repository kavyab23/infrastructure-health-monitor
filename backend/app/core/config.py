"""Application configuration loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Typed, environment-driven application settings."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    app_name: str = "Infrastructure Health Monitor"
    app_env: Literal["development", "staging", "production", "test"] = "development"
    log_level: str = "INFO"
    data_source_mode: Literal["simulated", "live"] = "simulated"
    simulation_seed_path: Path = PROJECT_ROOT / "scripts" / "sample_data"

    # Security & RBAC
    api_key_admin: str = Field(default="dev-admin-key")
    api_key_operator: str = Field(default="dev-operator-key")
    api_key_viewer: str = Field(default="dev-viewer-key")
    jwt_secret_key: str = Field(default="dev-jwt-secret-key-please-override-in-prod")
    jwt_algorithm: str = "HS256"

    # PostgreSQL / Database
    postgres_host: str = "localhost"
    postgres_port: int = 5432
    postgres_db: str = "infra_health"
    postgres_user: str = "infra_monitor"
    postgres_password: str = "change-me-db-password"
    database_url: str | None = None
    db_ssl_mode: str = "prefer"

    # Zabbix API
    zabbix_url: str = "http://localhost:8080/api_jsonrpc.php"
    zabbix_api_token: str = ""
    zabbix_username: str = ""
    zabbix_password: str = ""
    zabbix_timeout_seconds: float = 15.0
    zabbix_verify_ssl: bool = True

    # Graylog API
    graylog_url: str = "http://localhost:9000/api"
    graylog_api_token: str = ""
    graylog_username: str = ""
    graylog_password: str = ""
    graylog_timeout_seconds: float = 15.0
    graylog_verify_ssl: bool = True

    # Ollama & LangGraph AI
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2"
    ollama_temperature: float = 0.1
    ollama_timeout_seconds: float = 60.0
    ai_enabled: bool = True

    # ChromaDB & Runbooks
    chroma_persist_dir: Path = PROJECT_ROOT / "data" / "chroma"
    chroma_collection_name: str = "infrastructure_runbooks"
    runbooks_dir: Path = PROJECT_ROOT / "runbooks"

    # Anomaly Detection Thresholds
    cpu_warning_threshold: float = 75.0
    cpu_critical_threshold: float = 90.0
    memory_warning_threshold: float = 80.0
    memory_critical_threshold: float = 92.0
    disk_warning_threshold: float = 75.0
    disk_critical_threshold: float = 85.0
    disk_io_warning_iops: float = 2000.0
    network_error_rate_threshold: float = 0.02
    stale_host_minutes: int = 30
    baseline_zscore_threshold: float = 2.5
    log_spike_ratio_threshold: float = 2.0

    # Scheduler & Reporting
    scheduler_enabled: bool = True
    nightly_job_cron: str = "0 2 * * *"
    morning_report_cron: str = "0 7 * * *"
    report_output_dir: Path = PROJECT_ROOT / "data" / "reports"
    report_lookback_hours: int = 24

    # Email / SMTP
    email_enabled: bool = False
    smtp_host: str = "localhost"
    smtp_port: int = 587
    smtp_use_tls: bool = True
    smtp_username: str = ""
    smtp_password: str = ""
    email_from: str = "infra-monitor@example.com"
    email_recipients: str = ""

    @field_validator(
        "simulation_seed_path",
        "chroma_persist_dir",
        "runbooks_dir",
        "report_output_dir",
        mode="before",
    )
    @classmethod
    def _resolve_relative_path(cls, value: str | Path) -> Path:
        path = Path(value)
        if not path.is_absolute():
            return (PROJECT_ROOT / path).resolve()
        return path

    @property
    def effective_database_url(self) -> str:
        """Return configured DATABASE_URL or construct PostgreSQL DSN."""
        if self.database_url:
            return self.database_url
        return (
            f"postgresql+psycopg://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def recipient_list(self) -> list[str]:
        """Parse comma-separated email recipients."""
        return [item.strip() for item in self.email_recipients.split(",") if item.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
