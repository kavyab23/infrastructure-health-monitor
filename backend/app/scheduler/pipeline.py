"""End-to-end nightly monitoring pipeline: collect -> detect -> AI -> persist."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from backend.app.ai.runbook_store import RunbookKnowledgeBase
from backend.app.ai.workflow import AIAnalysisWorkflow
from backend.app.collectors.service import (
    CollectionService,
    build_24h_summary_stats,
    determine_server_status,
    target_record_date,
)
from backend.app.core.config import Settings
from backend.app.core.logging import get_logger
from backend.app.database.repository import MonitoringRepository
from backend.app.detection.engine import AnomalyDetector
from backend.app.integrations.graylog_client import GraylogClient
from backend.app.integrations.zabbix_client import ZabbixClient

logger = get_logger(__name__)


class MonitoringPipeline:
    """Coordinates full collection, anomaly detection, AI analysis, and DB persistence."""

    def __init__(
        self,
        *,
        settings: Settings,
        repo: MonitoringRepository,
        runbook_store: RunbookKnowledgeBase,
        ai_workflow: AIAnalysisWorkflow | None = None,
        zabbix_client: ZabbixClient | None = None,
        graylog_client: GraylogClient | None = None,
    ) -> None:
        self.settings = settings
        self.repo = repo
        self.runbook_store = runbook_store
        self.collector = CollectionService(
            settings=settings,
            repo=repo,
            zabbix_client=zabbix_client,
            graylog_client=graylog_client,
        )
        self.detector = AnomalyDetector(settings)
        self.ai_workflow = ai_workflow or AIAnalysisWorkflow(settings, runbook_store)

    def run(self, now: datetime | None = None) -> dict[str, Any]:
        """Execute full monitoring cycle and return summary metrics."""
        ref_time = now or datetime.now(timezone.utc)
        rec_date = target_record_date(ref_time)

        # Ensure runbooks are indexed
        self.runbook_store.sync_directory(repo=self.repo)

        # 1. Collect last 24h metrics & logs
        collection_stats = self.collector.collect_all(now=ref_time)

        servers = self.repo.list_servers(active_only=True)
        total_anomalies = 0
        total_recommendations = 0

        for server in servers:
            metrics_7d = self.repo.get_metrics_window(
                server.hostname, ref_time - timedelta(days=7), ref_time
            )
            metrics_24h = [
                m for m in metrics_7d if m.collected_at.replace(tzinfo=timezone.utc) >= ref_time - timedelta(hours=24)
            ]
            logs_24h = self.repo.get_logs_window(
                server.hostname, ref_time - timedelta(hours=24), ref_time
            )
            logs_prev_week = self.repo.get_logs_window(
                server.hostname,
                ref_time - timedelta(days=8),
                ref_time - timedelta(hours=24),
            )

            # 2. Deterministic anomaly detection
            findings, is_stale = self.detector.analyze_server(
                server=server,
                metrics=metrics_7d,
                logs_24h=logs_24h,
                logs_prev_week=logs_prev_week,
                now=ref_time,
            )

            # 3. Consolidated 24h health summary
            stats_24h = build_24h_summary_stats(metrics_24h, logs_24h)
            overall_status, risk_score = determine_server_status(
                is_stale=is_stale,
                findings_severities=[f.severity for f in findings],
            )
            summary_text = (
                f"{server.hostname} ({server.os_type}) status={overall_status}, "
                f"anomalies={len(findings)}, errors_24h={stats_24h['error_count_24h']}."
            )

            health_record = self.repo.upsert_health_record(
                server,
                {
                    "record_date": rec_date,
                    "overall_status": overall_status,
                    "risk_score": risk_score,
                    "anomaly_count": len(findings),
                    "summary": summary_text,
                    **stats_24h,
                },
            )

            # 4. Persist findings
            saved_findings = []
            for finding in findings:
                saved = self.repo.save_anomaly_finding(
                    server,
                    {
                        "metric_or_source": finding.metric_or_source,
                        "current_value": finding.current_value,
                        "expected_baseline": finding.expected_baseline,
                        "detection_method": finding.detection_method,
                        "severity": finding.severity,
                        "is_forecast": finding.is_forecast,
                        "evidence": finding.evidence,
                        "recommended_action": finding.recommended_action,
                        "fingerprint": finding.fingerprint,
                        "detected_at": finding.timestamp,
                    },
                    health_record=health_record,
                )
                saved_findings.append(saved)
                total_anomalies += 1

            # 5. LangGraph + Ollama analysis for servers with anomalies
            if findings:
                ai_result = self.ai_workflow.run(
                    hostname=server.hostname,
                    os_type=server.os_type,
                    findings=findings,
                )
                self.repo.save_ai_recommendation(
                    server,
                    ai_result,
                    finding=saved_findings[0] if saved_findings else None,
                )
                total_recommendations += 1

        self.repo.session.commit()
        logger.info(
            "monitoring_pipeline_completed",
            servers=len(servers),
            anomalies=total_anomalies,
            recommendations=total_recommendations,
        )
        return {
            "record_date": rec_date.isoformat(),
            "collection": collection_stats,
            "servers_processed": len(servers),
            "anomalies_detected": total_anomalies,
            "recommendations_generated": total_recommendations,
        }
