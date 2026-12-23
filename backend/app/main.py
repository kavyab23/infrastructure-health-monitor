"""FastAPI application entry point with lifespan initialization and error handling."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from backend.app.ai.runbook_store import RunbookKnowledgeBase
from backend.app.api.routes import router as api_router
from backend.app.core.config import get_settings
from backend.app.core.logging import configure_logging, get_logger
from backend.app.database.repository import MonitoringRepository
from backend.app.database.session import get_session_factory, init_db
from backend.app.scheduler.jobs import start_scheduler, stop_scheduler

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)
    init_db()

    session = get_session_factory()()
    try:
        repo = MonitoringRepository(session)
        kb = RunbookKnowledgeBase(settings)
        kb.sync_directory(repo=repo)
    finally:
        session.close()

    start_scheduler(settings)
    logger.info("application_started", mode=settings.data_source_mode, env=settings.app_env)
    yield
    stop_scheduler()
    logger.info("application_shutdown")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        description="AI-Powered Infrastructure Health Monitoring & Automated Reporting System",
        lifespan=lifespan,
    )
    app.include_router(api_router)

    @app.get("/health", tags=["Health"])
    def liveness_probe() -> dict[str, str]:
        return {"status": "ok"}

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.error("unhandled_api_exception", path=str(request.url.path), error=str(exc))
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error. Check application logs for details."},
        )

    return app


app = create_app()
