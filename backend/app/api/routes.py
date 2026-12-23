"""REST API endpoints for infrastructure health monitoring, reporting, and runbook management."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from backend.app.ai.runbook_store import RunbookKnowledgeBase, _extract_title_and_category
from backend.app.ai.workflow import OllamaClient
from backend.app.core.config import Settings, get_settings
from backend.app.core.security import Principal, Role, require_role
from backend.app.database.repository import MonitoringRepository
from backend.app.database.session import check_db_health, get_db
from backend.app.integrations.graylog_client import GraylogClient
from backend.app.integrations.zabbix_client import ZabbixClient
from backend.app.reports.generator import ReportService
from backend.app.scheduler.jobs import is_scheduler_running
from backend.app.scheduler.pipeline import MonitoringPipeline
from backend.app.schemas.api_schemas import (
    AIRecommendationResponse,
    AnomalyFindingResponse,
    DailyReportResponse,
    GenerateReportRequest,
    HealthRecordResponse,
    HealthSummaryResponse,
    MetricSnapshotResponse,
    RecommendationApprovalRequest,
    RunbookUploadResponse,
    ServerDetailResponse,
    ServerResponse,
    SystemStatusResponse,
)

router = APIRouter(prefix="/api", tags=["Monitoring API"])


def get_runbook_store(settings: Settings = Depends(get_settings)) -> RunbookKnowledgeBase:
    return RunbookKnowledgeBase(settings)


@router.get("/servers", response_model=list[ServerResponse])
def list_servers(
    os_type: str | None = Query(default=None, pattern="^(linux|windows)$"),
    db: Session = Depends(get_db),
    _: Principal = Depends(require_role(Role.VIEWER)),
):
    repo = MonitoringRepository(db)
    return repo.list_servers(os_type=os_type)


@router.get("/servers/{hostname}", response_model=ServerDetailResponse)
def get_server_detail(
    hostname: str,
    db: Session = Depends(get_db),
    _: Principal = Depends(require_role(Role.VIEWER)),
):
    repo = MonitoringRepository(db)
    server = repo.get_server_by_hostname(hostname)
    if server is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Server '{hostname}' not found.")

    latest = repo.get_latest_metric(hostname)
    anomalies = repo.list_anomalies(hostname=hostname, unresolved_only=True, limit=50)
    return ServerDetailResponse(
        id=server.id,
        hostname=server.hostname,
        os_type=server.os_type,
        os_version=server.os_version,
        ip_address=server.ip_address,
        environment=server.environment,
        is_active=server.is_active,
        last_seen_at=server.last_seen_at,
        latest_metrics=MetricSnapshotResponse.model_validate(latest) if latest else None,
        recent_anomalies_count=len(anomalies),
    )


@router.get("/health/summary", response_model=HealthSummaryResponse)
def get_health_summary(
    record_date: date | None = Query(default=None),
    db: Session = Depends(get_db),
    _: Principal = Depends(require_role(Role.VIEWER)),
):
    repo = MonitoringRepository(db)
    records = repo.get_health_records_for_date(record_date)
    effective_date = records[0].record_date if records else (record_date or date.today())
    return HealthSummaryResponse(
        record_date=effective_date,
        total_servers=len(records),
        healthy_servers=sum(1 for r in records if r.overall_status == "healthy"),
        at_risk_servers=sum(1 for r in records if r.overall_status == "at_risk"),
        critical_servers=sum(1 for r in records if r.overall_status == "critical"),
        offline_servers=sum(1 for r in records if r.overall_status == "offline"),
        total_anomalies=sum(r.anomaly_count for r in records),
        servers=[HealthRecordResponse.model_validate(r) for r in records],
    )


@router.get("/health/{hostname}", response_model=HealthRecordResponse)
def get_host_health(
    hostname: str,
    db: Session = Depends(get_db),
    _: Principal = Depends(require_role(Role.VIEWER)),
):
    repo = MonitoringRepository(db)
    record = repo.get_latest_health_record(hostname)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No health record found for '{hostname}'.",
        )
    return record


@router.get("/anomalies", response_model=list[AnomalyFindingResponse])
def list_anomalies(
    hostname: str | None = Query(default=None),
    severity: str | None = Query(default=None, pattern="^(Critical|High|Medium|Low)$"),
    unresolved_only: bool = Query(default=False),
    since_hours: int | None = Query(default=None, ge=1, le=720),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _: Principal = Depends(require_role(Role.VIEWER)),
):
    repo = MonitoringRepository(db)
    return repo.list_anomalies(
        hostname=hostname,
        severity=severity,
        unresolved_only=unresolved_only,
        since_hours=since_hours,
        limit=limit,
    )


@router.get("/recommendations", response_model=list[AIRecommendationResponse])
def list_recommendations(
    hostname: str | None = Query(default=None),
    risk_rank: str | None = Query(default=None, pattern="^(Critical|High|Medium|Low)$"),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _: Principal = Depends(require_role(Role.VIEWER)),
):
    repo = MonitoringRepository(db)
    return repo.list_recommendations(hostname=hostname, risk_rank=risk_rank, limit=limit)


@router.post("/recommendations/{rec_id}/approve", response_model=AIRecommendationResponse)
def approve_recommendation(
    rec_id: int,
    body: RecommendationApprovalRequest,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_role(Role.OPERATOR)),
):
    repo = MonitoringRepository(db)
    updated = repo.approve_recommendation(rec_id, body.decision, principal.subject)
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recommendation not found.")
    db.commit()
    return updated


@router.get("/reports", response_model=list[DailyReportResponse])
def list_reports(
    limit: int = Query(default=30, ge=1, le=365),
    db: Session = Depends(get_db),
    _: Principal = Depends(require_role(Role.VIEWER)),
):
    repo = MonitoringRepository(db)
    return repo.list_reports(limit=limit)


@router.post("/reports/generate", response_model=DailyReportResponse)
def generate_report(
    body: GenerateReportRequest = GenerateReportRequest(),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    kb: RunbookKnowledgeBase = Depends(get_runbook_store),
    _: Principal = Depends(require_role(Role.OPERATOR)),
):
    repo = MonitoringRepository(db)
    if body.run_pipeline_first:
        pipeline = MonitoringPipeline(settings=settings, repo=repo, runbook_store=kb)
        pipeline.run()
    report_service = ReportService(settings, repo)
    return report_service.generate_daily_report(
        report_date=body.report_date,
        send_email=body.send_email,
    )


@router.post("/pipeline/run")
def run_monitoring_pipeline(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    kb: RunbookKnowledgeBase = Depends(get_runbook_store),
    _: Principal = Depends(require_role(Role.OPERATOR)),
) -> dict[str, Any]:
    repo = MonitoringRepository(db)
    pipeline = MonitoringPipeline(settings=settings, repo=repo, runbook_store=kb)
    return pipeline.run()


@router.post("/runbooks/upload", response_model=RunbookUploadResponse)
async def upload_runbook(
    file: UploadFile = File(...),
    title: str | None = Form(default=None),
    category: str | None = Form(default=None),
    db: Session = Depends(get_db),
    kb: RunbookKnowledgeBase = Depends(get_runbook_store),
    principal: Principal = Depends(require_role(Role.ADMIN)),
):
    if not file.filename or not file.filename.lower().endswith((".md", ".txt")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .md or .txt runbook files are accepted.",
        )

    raw_bytes = await file.read()
    try:
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Runbook file must be valid UTF-8 text.",
        ) from exc

    if not content.strip():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Runbook content cannot be empty.")

    safe_name = Path(file.filename).name
    doc_id = Path(safe_name).stem.lower().replace(" ", "_")
    inferred_title, inferred_category = _extract_title_and_category(content, doc_id)

    repo = MonitoringRepository(db)
    result = kb.upsert_runbook(
        doc_id=doc_id,
        title=title or inferred_title,
        category=(category or inferred_category).lower(),
        filename=safe_name,
        content=content,
        uploaded_by=principal.subject,
        repo=repo,
        write_file=True,
    )
    db.commit()
    return RunbookUploadResponse(**result)


@router.get("/system/status", response_model=SystemStatusResponse)
def system_status(
    settings: Settings = Depends(get_settings),
    kb: RunbookKnowledgeBase = Depends(get_runbook_store),
    _: Principal = Depends(require_role(Role.VIEWER)),
):
    db_ok = check_db_health()
    chroma_ok = kb.health_check()
    ollama_ok = OllamaClient(settings).health_check()

    checks: dict[str, Any] = {
        "database": "ok" if db_ok else "unreachable",
        "chromadb": "ok" if chroma_ok else "unreachable",
        "ollama": "ok" if ollama_ok else "unreachable (deterministic fallback active)",
    }

    if settings.data_source_mode == "live":
        with ZabbixClient(settings) as zbx:
            checks["zabbix"] = "ok" if zbx.health_check() else "unreachable"
        with GraylogClient(settings) as glg:
            checks["graylog"] = "ok" if glg.health_check() else "unreachable"
    else:
        checks["zabbix"] = "simulated"
        checks["graylog"] = "simulated"

    overall = "healthy" if (db_ok and chroma_ok) else "degraded"
    return SystemStatusResponse(
        status=overall,
        app_name=settings.app_name,
        environment=settings.app_env,
        data_source_mode=settings.data_source_mode,
        database_connected=db_ok,
        ollama_reachable=ollama_ok,
        chromadb_ready=chroma_ok,
        runbook_count=kb.count_chunks() if chroma_ok else 0,
        scheduler_running=is_scheduler_running(),
        checks=checks,
    )
