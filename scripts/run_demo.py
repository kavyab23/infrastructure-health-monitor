"""Run an end-to-end local demonstration using simulated Linux & Windows server telemetry."""

from __future__ import annotations

import json
import os
from pathlib import Path

from backend.app.ai.runbook_store import RunbookKnowledgeBase
from backend.app.core.config import Settings
from backend.app.core.logging import configure_logging
from backend.app.database.repository import MonitoringRepository
from backend.app.database.session import get_session_factory, init_db, reset_engine
from backend.app.reports.generator import ReportService
from backend.app.scheduler.pipeline import MonitoringPipeline


def main() -> None:
    os.environ.setdefault("DATA_SOURCE_MODE", "simulated")
    os.environ.setdefault("DATABASE_URL", "sqlite:///./data/demo_infra_health.db")

    Path("data").mkdir(exist_ok=True)
    settings = Settings()
    configure_logging(settings.log_level)
    reset_engine(settings)
    init_db()

    session = get_session_factory()()
    try:
        repo = MonitoringRepository(session)
        kb = RunbookKnowledgeBase(settings)
        pipeline = MonitoringPipeline(settings=settings, repo=repo, runbook_store=kb)
        pipeline_result = pipeline.run()

        report_service = ReportService(settings, repo)
        report = report_service.generate_daily_report(send_email=False)

        output = {
            "pipeline": pipeline_result,
            "report": {
                "report_date": report.report_date.isoformat(),
                "total_servers": report.total_servers,
                "healthy": report.healthy_servers,
                "at_risk": report.at_risk_servers,
                "critical": report.critical_servers,
                "offline": report.offline_servers,
                "html_path": report.html_path,
                "executive_summary": report.executive_summary,
            },
        }
        print(json.dumps(output, indent=2))
    finally:
        session.close()


if __name__ == "__main__":
    main()
