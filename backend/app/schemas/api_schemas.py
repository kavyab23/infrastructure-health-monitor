"""Pydantic schemas for internal data transfer and FastAPI responses."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


SeverityLevel = Literal["Critical", "High", "Medium", "Low"]
HealthStatus = Literal["healthy", "at_risk", "critical", "offline"]


class ServerResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    hostname: str
    os_type: str
    os_version: str
    ip_address: str | None = None
    environment: str
    is_active: bool
    last_seen_at: datetime | None = None


class MetricSnapshotResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    collected_at: datetime
    cpu_usage_pct: float | None = None
    memory_usage_pct: float | None = None
    disk_usage_pct: float | None = None
    filesystem_usage: dict[str, float] = Field(default_factory=dict)
    disk_read_iops: float | None = None
    disk_write_iops: float | None = None
    network_in_bps: float | None = None
    network_out_bps: float | None = None
    network_error_rate: float | None = None
    running_services_count: int | None = None
    failed_services: list[str] = Field(default_factory=list)
    uptime_seconds: int | None = None
    is_available: bool
    performance_score: float | None = None
    source: str


class ServerDetailResponse(ServerResponse):
    latest_metrics: MetricSnapshotResponse | None = None
    recent_anomalies_count: int = 0


class HealthRecordResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    hostname: str
    os_type: str
    record_date: date
    overall_status: str
    risk_score: float
    cpu_avg_24h: float | None = None
    cpu_max_24h: float | None = None
    memory_avg_24h: float | None = None
    memory_max_24h: float | None = None
    disk_max_pct: float | None = None
    network_avg_bps: float | None = None
    uptime_seconds: int | None = None
    availability_pct: float
    error_count_24h: int
    warning_count_24h: int
    anomaly_count: int
    summary: str
    created_at: datetime


class HealthSummaryResponse(BaseModel):
    record_date: date
    total_servers: int
    healthy_servers: int
    at_risk_servers: int
    critical_servers: int
    offline_servers: int
    total_anomalies: int
    servers: list[HealthRecordResponse]


class AnomalyFindingSchema(BaseModel):
    """Structured finding schema produced by deterministic anomaly detection."""

    hostname: str
    metric_or_source: str
    current_value: str
    expected_baseline: str
    detection_method: str
    severity: SeverityLevel
    timestamp: datetime
    evidence: str
    recommended_action: str
    is_forecast: bool = False
    fingerprint: str = ""


class AnomalyFindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    hostname: str
    metric_or_source: str
    current_value: str
    expected_baseline: str
    detection_method: str
    severity: str
    is_forecast: bool
    evidence: str
    recommended_action: str
    detected_at: datetime
    resolved: bool


class AIRecommendationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    finding_id: int | None = None
    hostname: str
    risk_rank: str
    explanation: str
    preventive_actions: list[str]
    runbook_citations: list[str]
    has_matching_runbook: bool
    executive_summary: str
    model_used: str
    approval_status: str
    approved_by: str | None = None
    approved_at: datetime | None = None
    created_at: datetime


class RecommendationApprovalRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    notes: str | None = None


class DailyReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    report_date: date
    total_servers: int
    healthy_servers: int
    at_risk_servers: int
    critical_servers: int
    offline_servers: int
    total_anomalies: int
    executive_summary: str
    html_path: str
    email_sent: bool
    email_recipients: str
    created_at: datetime


class GenerateReportRequest(BaseModel):
    report_date: date | None = None
    send_email: bool = False
    run_pipeline_first: bool = True


class RunbookUploadResponse(BaseModel):
    doc_id: str
    title: str
    category: str
    filename: str
    chunk_count: int
    checksum: str


class SystemStatusResponse(BaseModel):
    status: Literal["healthy", "degraded"]
    app_name: str
    environment: str
    data_source_mode: str
    database_connected: bool
    ollama_reachable: bool
    chromadb_ready: bool
    runbook_count: int
    scheduler_running: bool
    checks: dict[str, Any] = Field(default_factory=dict)
