"""Pytest configuration and shared fixtures."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from backend.app.core.config import PROJECT_ROOT, Settings, get_settings
from backend.app.database.repository import MonitoringRepository
from backend.app.database.session import get_session_factory, init_db, reset_engine


@pytest.fixture()
def test_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    """Create isolated per-test settings pointing to temporary DB, ChromaDB, and reports."""
    db_file = tmp_path / "test_health.db"
    chroma_dir = tmp_path / "chroma"
    reports_dir = tmp_path / "reports"
    runbooks_dir = tmp_path / "runbooks"
    shutil.copytree(PROJECT_ROOT / "runbooks", runbooks_dir)

    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATA_SOURCE_MODE", "simulated")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("CHROMA_PERSIST_DIR", str(chroma_dir))
    monkeypatch.setenv("REPORT_OUTPUT_DIR", str(reports_dir))
    monkeypatch.setenv("RUNBOOKS_DIR", str(runbooks_dir))
    monkeypatch.setenv("SCHEDULER_ENABLED", "false")
    monkeypatch.setenv("API_KEY_ADMIN", "test-admin-key")
    monkeypatch.setenv("API_KEY_OPERATOR", "test-operator-key")
    monkeypatch.setenv("API_KEY_VIEWER", "test-viewer-key")
    monkeypatch.setenv("ZABBIX_API_TOKEN", "test-zbx-token")
    monkeypatch.setenv("GRAYLOG_API_TOKEN", "test-glg-token")

    get_settings.cache_clear()
    settings = get_settings()
    reset_engine(settings)
    init_db()
    yield settings
    get_settings.cache_clear()


@pytest.fixture()
def db_repo(test_settings: Settings) -> MonitoringRepository:
    session = get_session_factory()()
    try:
        yield MonitoringRepository(session)
    finally:
        session.close()
