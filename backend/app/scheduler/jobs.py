"""APScheduler background jobs for nightly analysis and morning email reports."""

from __future__ import annotations

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

from backend.app.ai.runbook_store import RunbookKnowledgeBase
from backend.app.core.config import Settings, get_settings
from backend.app.core.logging import get_logger
from backend.app.database.repository import MonitoringRepository
from backend.app.database.session import get_session_factory
from backend.app.reports.generator import ReportService
from backend.app.scheduler.pipeline import MonitoringPipeline

logger = get_logger(__name__)

_scheduler: BackgroundScheduler | None = None


def run_nightly_monitoring_job() -> None:
    """Nightly job: collect last 24h telemetry, detect anomalies, run AI, save DB records."""
    settings = get_settings()
    session = get_session_factory()()
    try:
        repo = MonitoringRepository(session)
        kb = RunbookKnowledgeBase(settings)
        pipeline = MonitoringPipeline(settings=settings, repo=repo, runbook_store=kb)
        pipeline.run()
    except Exception as exc:
        session.rollback()
        logger.error("nightly_monitoring_job_failed", error=str(exc))
    finally:
        session.close()


def run_morning_report_job() -> None:
    """Morning job: generate fleet summary HTML report and email recipients."""
    settings = get_settings()
    session = get_session_factory()()
    try:
        repo = MonitoringRepository(session)
        report_service = ReportService(settings, repo)
        report_service.generate_daily_report(send_email=settings.email_enabled)
    except Exception as exc:
        session.rollback()
        logger.error("morning_report_job_failed", error=str(exc))
    finally:
        session.close()


def start_scheduler(settings: Settings) -> BackgroundScheduler | None:
    """Start APScheduler with nightly and morning cron triggers."""
    global _scheduler
    if not settings.scheduler_enabled:
        logger.info("scheduler_disabled")
        return None
    if _scheduler is not None and _scheduler.running:
        return _scheduler

    scheduler = BackgroundScheduler(timezone="UTC")
    scheduler.add_job(
        run_nightly_monitoring_job,
        trigger=CronTrigger.from_crontab(settings.nightly_job_cron, timezone="UTC"),
        id="nightly_monitoring",
        replace_existing=True,
    )
    scheduler.add_job(
        run_morning_report_job,
        trigger=CronTrigger.from_crontab(settings.morning_report_cron, timezone="UTC"),
        id="morning_report",
        replace_existing=True,
    )
    scheduler.start()
    _scheduler = scheduler
    logger.info(
        "scheduler_started",
        nightly_cron=settings.nightly_job_cron,
        morning_cron=settings.morning_report_cron,
    )
    return scheduler


def stop_scheduler() -> None:
    """Gracefully shut down APScheduler."""
    global _scheduler
    if _scheduler is not None and _scheduler.running:
        _scheduler.shutdown(wait=False)
        logger.info("scheduler_stopped")
    _scheduler = None


def is_scheduler_running() -> bool:
    return bool(_scheduler is not None and _scheduler.running)
