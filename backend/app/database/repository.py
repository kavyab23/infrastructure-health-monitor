"""Repository layer for safe, deduplicated database persistence and queries."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from backend.app.models.entities import (
    AIRecommendation,
    AnomalyFinding,
    DailyReport,
    HealthRecord,
    MetricSnapshot,
    RunbookMetadata,
    Server,
    SystemLog,
)


def _normalize_dt(dt: datetime) -> datetime:
    """Ensure datetime is UTC-aware for consistent comparisons."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class MonitoringRepository:
    """Data access layer for infrastructure health entities."""

    def __init__(self, session: Session) -> None:
        self.session = session

    # --- Servers ---
    def upsert_server(
        self,
        *,
        hostname: str,
        os_type: str,
        os_version: str = "unknown",
        ip_address: str | None = None,
        environment: str = "production",
        zabbix_host_id: str | None = None,
        graylog_source: str | None = None,
        last_seen_at: datetime | None = None,
    ) -> Server:
        server = self.get_server_by_hostname(hostname)
        if server is None:
            server = Server(
                hostname=hostname,
                os_type=os_type.lower(),
                os_version=os_version,
                ip_address=ip_address,
                environment=environment,
                zabbix_host_id=zabbix_host_id,
                graylog_source=graylog_source or hostname,
                last_seen_at=_normalize_dt(last_seen_at) if last_seen_at else None,
            )
            self.session.add(server)
            self.session.flush()
            return server

        server.os_type = os_type.lower()
        if os_version and os_version != "unknown":
            server.os_version = os_version
        if ip_address:
            server.ip_address = ip_address
        if environment:
            server.environment = environment
        if zabbix_host_id:
            server.zabbix_host_id = zabbix_host_id
        if graylog_source:
            server.graylog_source = graylog_source
        if last_seen_at is not None:
            norm_seen = _normalize_dt(last_seen_at)
            existing_seen = _normalize_dt(server.last_seen_at) if server.last_seen_at else None
            if existing_seen is None or norm_seen > existing_seen:
                server.last_seen_at = norm_seen
        self.session.flush()
        return server

    def get_server_by_hostname(self, hostname: str) -> Server | None:
        stmt = select(Server).where(Server.hostname == hostname)
        return self.session.execute(stmt).scalar_one_or_none()

    def list_servers(self, os_type: str | None = None, active_only: bool = True) -> list[Server]:
        stmt = select(Server)
        if active_only:
            stmt = stmt.where(Server.is_active.is_(True))
        if os_type:
            stmt = stmt.where(Server.os_type == os_type.lower())
        stmt = stmt.order_by(Server.hostname.asc())
        return list(self.session.execute(stmt).scalars().all())

    # --- Metrics ---
    def save_metric_snapshot(self, server: Server, payload: dict[str, Any]) -> MetricSnapshot:
        collected_at = _normalize_dt(payload["collected_at"])
        existing = self.session.execute(
            select(MetricSnapshot).where(
                MetricSnapshot.server_id == server.id,
                MetricSnapshot.collected_at == collected_at,
            )
        ).scalar_one_or_none()
        if existing is not None:
            return existing

        snapshot = MetricSnapshot(
            server_id=server.id,
            hostname=server.hostname,
            collected_at=collected_at,
            cpu_usage_pct=payload.get("cpu_usage_pct"),
            memory_usage_pct=payload.get("memory_usage_pct"),
            disk_usage_pct=payload.get("disk_usage_pct"),
            filesystem_usage=payload.get("filesystem_usage") or {},
            disk_read_iops=payload.get("disk_read_iops"),
            disk_write_iops=payload.get("disk_write_iops"),
            network_in_bps=payload.get("network_in_bps"),
            network_out_bps=payload.get("network_out_bps"),
            network_error_rate=payload.get("network_error_rate"),
            running_services_count=payload.get("running_services_count"),
            failed_services=payload.get("failed_services") or [],
            uptime_seconds=payload.get("uptime_seconds"),
            is_available=bool(payload.get("is_available", True)),
            performance_score=payload.get("performance_score"),
            source=payload.get("source", "zabbix"),
            raw_payload=payload.get("raw_payload") or {},
        )
        self.session.add(snapshot)
        self.session.flush()
        return snapshot

    def get_latest_metric(self, hostname: str) -> MetricSnapshot | None:
        stmt = (
            select(MetricSnapshot)
            .where(MetricSnapshot.hostname == hostname)
            .order_by(desc(MetricSnapshot.collected_at))
            .limit(1)
        )
        return self.session.execute(stmt).scalar_one_or_none()

    def get_metrics_window(
        self, hostname: str, start_time: datetime, end_time: datetime
    ) -> list[MetricSnapshot]:
        stmt = (
            select(MetricSnapshot)
            .where(
                MetricSnapshot.hostname == hostname,
                MetricSnapshot.collected_at >= _normalize_dt(start_time),
                MetricSnapshot.collected_at <= _normalize_dt(end_time),
            )
            .order_by(MetricSnapshot.collected_at.asc())
        )
        return list(self.session.execute(stmt).scalars().all())

    # --- Logs ---
    def save_system_log(self, server: Server, payload: dict[str, Any]) -> SystemLog:
        logged_at = _normalize_dt(payload["logged_at"])
        fingerprint = str(payload["fingerprint"])
        existing = self.session.execute(
            select(SystemLog).where(
                SystemLog.server_id == server.id,
                SystemLog.fingerprint == fingerprint,
                SystemLog.logged_at == logged_at,
            )
        ).scalar_one_or_none()
        if existing is not None:
            return existing

        log_entry = SystemLog(
            server_id=server.id,
            hostname=server.hostname,
            os_type=server.os_type,
            source_collector=payload.get("source_collector", "simulated"),
            log_source=payload.get("log_source", "syslog"),
            severity=str(payload.get("severity", "ERROR")).upper(),
            event_id=payload.get("event_id"),
            message=payload["message"],
            fingerprint=fingerprint,
            occurrence_count=int(payload.get("occurrence_count", 1)),
            logged_at=logged_at,
        )
        self.session.add(log_entry)
        self.session.flush()
        return log_entry

    def get_logs_window(
        self, hostname: str, start_time: datetime, end_time: datetime
    ) -> list[SystemLog]:
        stmt = (
            select(SystemLog)
            .where(
                SystemLog.hostname == hostname,
                SystemLog.logged_at >= _normalize_dt(start_time),
                SystemLog.logged_at <= _normalize_dt(end_time),
            )
            .order_by(SystemLog.logged_at.asc())
        )
        return list(self.session.execute(stmt).scalars().all())

    # --- Health Records ---
    def upsert_health_record(self, server: Server, payload: dict[str, Any]) -> HealthRecord:
        record_date: date = payload["record_date"]
        existing = self.session.execute(
            select(HealthRecord).where(
                HealthRecord.server_id == server.id,
                HealthRecord.record_date == record_date,
            )
        ).scalar_one_or_none()

        fields = (
            "overall_status",
            "risk_score",
            "cpu_avg_24h",
            "cpu_max_24h",
            "memory_avg_24h",
            "memory_max_24h",
            "disk_max_pct",
            "network_avg_bps",
            "uptime_seconds",
            "availability_pct",
            "error_count_24h",
            "warning_count_24h",
            "anomaly_count",
            "summary",
        )
        if existing is None:
            record = HealthRecord(
                server_id=server.id,
                hostname=server.hostname,
                os_type=server.os_type,
                record_date=record_date,
                **{k: payload.get(k) for k in fields if k in payload},
            )
            self.session.add(record)
            self.session.flush()
            return record

        for key in fields:
            if key in payload:
                setattr(existing, key, payload[key])
        self.session.flush()
        return existing

    def get_latest_health_record(self, hostname: str) -> HealthRecord | None:
        stmt = (
            select(HealthRecord)
            .where(HealthRecord.hostname == hostname)
            .order_by(desc(HealthRecord.record_date))
            .limit(1)
        )
        return self.session.execute(stmt).scalar_one_or_none()

    def get_health_records_for_date(self, target_date: date | None = None) -> list[HealthRecord]:
        if target_date is None:
            latest_date = self.session.execute(
                select(HealthRecord.record_date).order_by(desc(HealthRecord.record_date)).limit(1)
            ).scalar_one_or_none()
            if latest_date is None:
                return []
            target_date = latest_date
        stmt = (
            select(HealthRecord)
            .where(HealthRecord.record_date == target_date)
            .order_by(desc(HealthRecord.risk_score), HealthRecord.hostname.asc())
        )
        return list(self.session.execute(stmt).scalars().all())

    # --- Anomaly Findings ---
    def save_anomaly_finding(
        self,
        server: Server,
        payload: dict[str, Any],
        health_record: HealthRecord | None = None,
    ) -> AnomalyFinding:
        detected_at = _normalize_dt(payload["detected_at"])
        fingerprint = str(payload["fingerprint"])
        existing = self.session.execute(
            select(AnomalyFinding).where(
                AnomalyFinding.server_id == server.id,
                AnomalyFinding.fingerprint == fingerprint,
                AnomalyFinding.detected_at == detected_at,
            )
        ).scalar_one_or_none()
        if existing is not None:
            if health_record is not None and existing.health_record_id is None:
                existing.health_record_id = health_record.id
                self.session.flush()
            return existing

        finding = AnomalyFinding(
            server_id=server.id,
            health_record_id=health_record.id if health_record else None,
            hostname=server.hostname,
            metric_or_source=payload["metric_or_source"],
            current_value=str(payload["current_value"]),
            expected_baseline=str(payload["expected_baseline"]),
            detection_method=payload["detection_method"],
            severity=payload["severity"],
            is_forecast=bool(payload.get("is_forecast", False)),
            evidence=payload["evidence"],
            recommended_action=payload["recommended_action"],
            fingerprint=fingerprint,
            detected_at=detected_at,
            resolved=bool(payload.get("resolved", False)),
        )
        self.session.add(finding)
        self.session.flush()
        return finding

    def list_anomalies(
        self,
        *,
        hostname: str | None = None,
        severity: str | None = None,
        unresolved_only: bool = False,
        since_hours: int | None = None,
        limit: int = 100,
    ) -> list[AnomalyFinding]:
        stmt = select(AnomalyFinding)
        if hostname:
            stmt = stmt.where(AnomalyFinding.hostname == hostname)
        if severity:
            stmt = stmt.where(AnomalyFinding.severity == severity)
        if unresolved_only:
            stmt = stmt.where(AnomalyFinding.resolved.is_(False))
        if since_hours is not None:
            cutoff = datetime.now(timezone.utc) - timedelta(hours=since_hours)
            stmt = stmt.where(AnomalyFinding.detected_at >= cutoff)
        stmt = stmt.order_by(desc(AnomalyFinding.detected_at)).limit(limit)
        return list(self.session.execute(stmt).scalars().all())

    # --- AI Recommendations ---
    def save_ai_recommendation(
        self,
        server: Server,
        payload: dict[str, Any],
        finding: AnomalyFinding | None = None,
    ) -> AIRecommendation:
        rec = AIRecommendation(
            server_id=server.id,
            finding_id=finding.id if finding else None,
            hostname=server.hostname,
            risk_rank=payload["risk_rank"],
            explanation=payload["explanation"],
            preventive_actions=payload.get("preventive_actions") or [],
            runbook_citations=payload.get("runbook_citations") or [],
            has_matching_runbook=bool(payload.get("has_matching_runbook", False)),
            executive_summary=payload["executive_summary"],
            model_used=payload.get("model_used", "ollama"),
            approval_status="pending_human_approval",
        )
        self.session.add(rec)
        self.session.flush()
        return rec

    def list_recommendations(
        self,
        *,
        hostname: str | None = None,
        risk_rank: str | None = None,
        limit: int = 100,
    ) -> list[AIRecommendation]:
        stmt = select(AIRecommendation)
        if hostname:
            stmt = stmt.where(AIRecommendation.hostname == hostname)
        if risk_rank:
            stmt = stmt.where(AIRecommendation.risk_rank == risk_rank)
        stmt = stmt.order_by(desc(AIRecommendation.created_at)).limit(limit)
        return list(self.session.execute(stmt).scalars().all())

    def approve_recommendation(
        self, rec_id: int, decision: str, approved_by: str
    ) -> AIRecommendation | None:
        rec = self.session.get(AIRecommendation, rec_id)
        if rec is None:
            return None
        rec.approval_status = decision
        rec.approved_by = approved_by
        rec.approved_at = datetime.now(timezone.utc)
        self.session.flush()
        return rec

    # --- Daily Reports ---
    def upsert_daily_report(self, payload: dict[str, Any]) -> DailyReport:
        report_date: date = payload["report_date"]
        existing = self.session.execute(
            select(DailyReport).where(DailyReport.report_date == report_date)
        ).scalar_one_or_none()
        fields = (
            "total_servers",
            "healthy_servers",
            "at_risk_servers",
            "critical_servers",
            "offline_servers",
            "total_anomalies",
            "executive_summary",
            "html_path",
            "email_sent",
            "email_recipients",
        )
        if existing is None:
            report = DailyReport(
                report_date=report_date,
                **{k: payload[k] for k in fields if k in payload},
            )
            self.session.add(report)
            self.session.flush()
            return report

        for key in fields:
            if key in payload:
                setattr(existing, key, payload[key])
        self.session.flush()
        return existing

    def list_reports(self, limit: int = 30) -> list[DailyReport]:
        stmt = select(DailyReport).order_by(desc(DailyReport.report_date)).limit(limit)
        return list(self.session.execute(stmt).scalars().all())

    # --- Runbook Metadata ---
    def upsert_runbook_metadata(self, payload: dict[str, Any]) -> RunbookMetadata:
        doc_id = payload["doc_id"]
        existing = self.session.execute(
            select(RunbookMetadata).where(RunbookMetadata.doc_id == doc_id)
        ).scalar_one_or_none()
        fields = ("title", "category", "filename", "source_path", "chunk_count", "checksum", "uploaded_by")
        if existing is None:
            meta = RunbookMetadata(doc_id=doc_id, **{k: payload[k] for k in fields})
            self.session.add(meta)
            self.session.flush()
            return meta
        for key in fields:
            setattr(existing, key, payload[key])
        self.session.flush()
        return existing

    def list_runbooks(self) -> list[RunbookMetadata]:
        stmt = select(RunbookMetadata).order_by(RunbookMetadata.category.asc(), RunbookMetadata.title.asc())
        return list(self.session.execute(stmt).scalars().all())
