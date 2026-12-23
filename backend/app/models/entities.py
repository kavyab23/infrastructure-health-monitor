"""SQLAlchemy ORM models for infrastructure health monitoring."""

from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.database.session import Base

JSONType = JSON().with_variant(JSONB(), "postgresql")


def utcnow() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class Server(Base):
    """Monitored Linux or Windows host inventory record."""

    __tablename__ = "servers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    hostname: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    os_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    os_version: Mapped[str] = mapped_column(String(128), default="unknown", nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    environment: Mapped[str] = mapped_column(String(64), default="production", nullable=False)
    zabbix_host_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    graylog_source: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    metrics: Mapped[list[MetricSnapshot]] = relationship(
        back_populates="server", cascade="all, delete-orphan"
    )
    logs: Mapped[list[SystemLog]] = relationship(
        back_populates="server", cascade="all, delete-orphan"
    )
    health_records: Mapped[list[HealthRecord]] = relationship(
        back_populates="server", cascade="all, delete-orphan"
    )
    anomalies: Mapped[list[AnomalyFinding]] = relationship(
        back_populates="server", cascade="all, delete-orphan"
    )
    recommendations: Mapped[list[AIRecommendation]] = relationship(
        back_populates="server", cascade="all, delete-orphan"
    )


class MetricSnapshot(Base):
    """Normalized time-series infrastructure metrics collected per host."""

    __tablename__ = "metric_snapshots"
    __table_args__ = (
        UniqueConstraint("server_id", "collected_at", name="uq_metric_server_timestamp"),
        Index("ix_metric_hostname_collected", "hostname", "collected_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    server_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("servers.id", ondelete="CASCADE"), nullable=False
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)

    cpu_usage_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_usage_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    disk_usage_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    filesystem_usage: Mapped[dict[str, float]] = mapped_column(JSONType, default=dict, nullable=False)
    disk_read_iops: Mapped[float | None] = mapped_column(Float, nullable=True)
    disk_write_iops: Mapped[float | None] = mapped_column(Float, nullable=True)
    network_in_bps: Mapped[float | None] = mapped_column(Float, nullable=True)
    network_out_bps: Mapped[float | None] = mapped_column(Float, nullable=True)
    network_error_rate: Mapped[float | None] = mapped_column(Float, nullable=True)
    running_services_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    failed_services: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    uptime_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    is_available: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    performance_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    source: Mapped[str] = mapped_column(String(32), default="zabbix", nullable=False)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)

    server: Mapped[Server] = relationship(back_populates="metrics")


class SystemLog(Base):
    """Centralized Linux syslog/Filebeat and Windows Event Log/Winlogbeat records."""

    __tablename__ = "system_logs"
    __table_args__ = (
        UniqueConstraint(
            "server_id", "fingerprint", "logged_at", name="uq_syslog_server_fp_time"
        ),
        Index("ix_syslog_hostname_severity_time", "hostname", "severity", "logged_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    server_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("servers.id", ondelete="CASCADE"), nullable=False
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    os_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source_collector: Mapped[str] = mapped_column(String(32), nullable=False)
    log_source: Mapped[str] = mapped_column(String(128), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    event_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    logged_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    server: Mapped[Server] = relationship(back_populates="logs")


class HealthRecord(Base):
    """One consolidated daily health summary record per server."""

    __tablename__ = "health_records"
    __table_args__ = (
        UniqueConstraint("server_id", "record_date", name="uq_health_server_date"),
        Index("ix_health_date_status", "record_date", "overall_status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    server_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("servers.id", ondelete="CASCADE"), nullable=False
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    os_type: Mapped[str] = mapped_column(String(32), nullable=False)
    record_date: Mapped[date] = mapped_column(Date, nullable=False, index=True)
    overall_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    cpu_avg_24h: Mapped[float | None] = mapped_column(Float, nullable=True)
    cpu_max_24h: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_avg_24h: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_max_24h: Mapped[float | None] = mapped_column(Float, nullable=True)
    disk_max_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    network_avg_bps: Mapped[float | None] = mapped_column(Float, nullable=True)
    uptime_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    availability_pct: Mapped[float] = mapped_column(Float, default=100.0, nullable=False)
    error_count_24h: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    warning_count_24h: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    anomaly_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    server: Mapped[Server] = relationship(back_populates="health_records")
    anomalies: Mapped[list[AnomalyFinding]] = relationship(back_populates="health_record")


class AnomalyFinding(Base):
    """Structured finding produced by deterministic anomaly detection."""

    __tablename__ = "anomaly_findings"
    __table_args__ = (
        UniqueConstraint("server_id", "fingerprint", "detected_at", name="uq_anomaly_fp_time"),
        Index("ix_anomaly_host_sev_time", "hostname", "severity", "detected_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    server_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("servers.id", ondelete="CASCADE"), nullable=False
    )
    health_record_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("health_records.id", ondelete="SET NULL"), nullable=True
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    metric_or_source: Mapped[str] = mapped_column(String(128), nullable=False)
    current_value: Mapped[str] = mapped_column(String(255), nullable=False)
    expected_baseline: Mapped[str] = mapped_column(String(255), nullable=False)
    detection_method: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    is_forecast: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    resolved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    server: Mapped[Server] = relationship(back_populates="anomalies")
    health_record: Mapped[HealthRecord | None] = relationship(back_populates="anomalies")
    recommendations: Mapped[list[AIRecommendation]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )


class AIRecommendation(Base):
    """Grounded AI analysis and human-approved preventive recommendations."""

    __tablename__ = "ai_recommendations"
    __table_args__ = (
        Index("ix_airec_host_rank_created", "hostname", "risk_rank", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    server_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("servers.id", ondelete="CASCADE"), nullable=False
    )
    finding_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("anomaly_findings.id", ondelete="CASCADE"), nullable=True
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    risk_rank: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    preventive_actions: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    runbook_citations: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    has_matching_runbook: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    executive_summary: Mapped[str] = mapped_column(Text, nullable=False)
    model_used: Mapped[str] = mapped_column(String(64), nullable=False)
    approval_status: Mapped[str] = mapped_column(
        String(32), default="pending_human_approval", nullable=False
    )
    approved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    server: Mapped[Server] = relationship(back_populates="recommendations")
    finding: Mapped[AnomalyFinding | None] = relationship(back_populates="recommendations")


class DailyReport(Base):
    """Daily fleet-level HTML report metadata and email delivery status."""

    __tablename__ = "daily_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_date: Mapped[date] = mapped_column(Date, unique=True, nullable=False, index=True)
    total_servers: Mapped[int] = mapped_column(Integer, nullable=False)
    healthy_servers: Mapped[int] = mapped_column(Integer, nullable=False)
    at_risk_servers: Mapped[int] = mapped_column(Integer, nullable=False)
    critical_servers: Mapped[int] = mapped_column(Integer, nullable=False)
    offline_servers: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_anomalies: Mapped[int] = mapped_column(Integer, nullable=False)
    executive_summary: Mapped[str] = mapped_column(Text, nullable=False)
    html_path: Mapped[str] = mapped_column(String(512), nullable=False)
    email_sent: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    email_recipients: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class RunbookMetadata(Base):
    """Metadata registry for runbook documents indexed into ChromaDB."""

    __tablename__ = "runbook_metadata"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    doc_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    source_path: Mapped[str] = mapped_column(String(512), nullable=False)
    chunk_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    uploaded_by: Mapped[str] = mapped_column(String(128), default="system", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )
