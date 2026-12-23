"""Unified collection service supporting simulated and live Zabbix/Graylog telemetry."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Any

import numpy as np
import pandas as pd

from backend.app.collectors.normalizer import (
    detect_os_type,
    normalize_graylog_message,
    normalize_zabbix_items,
)
from backend.app.collectors.simulator import generate_simulated_fleet
from backend.app.core.config import Settings
from backend.app.core.logging import get_logger
from backend.app.database.repository import MonitoringRepository
from backend.app.integrations.graylog_client import GraylogClient
from backend.app.integrations.zabbix_client import ZabbixClient
from backend.app.models.entities import MetricSnapshot, Server, SystemLog

logger = get_logger(__name__)


class CollectionService:
    """Collects, normalizes, and persists metrics and logs per server."""

    def __init__(
        self,
        settings: Settings,
        repo: MonitoringRepository,
        zabbix_client: ZabbixClient | None = None,
        graylog_client: GraylogClient | None = None,
    ) -> None:
        self.settings = settings
        self.repo = repo
        self.zabbix_client = zabbix_client
        self.graylog_client = graylog_client

    def collect_all(self, now: datetime | None = None) -> dict[str, Any]:
        """Collect metrics and logs using configured mode ('simulated' or 'live')."""
        ref_time = now or datetime.now(timezone.utc)
        if self.settings.data_source_mode == "simulated":
            return self._collect_simulated(ref_time)
        return self._collect_live(ref_time)

    def _collect_simulated(self, ref_time: datetime) -> dict[str, Any]:
        bundle = generate_simulated_fleet(ref_time)
        persisted_servers: list[Server] = []
        metrics_saved = 0
        logs_saved = 0

        for srv_info in bundle["servers"]:
            hostname = srv_info["hostname"]
            host_metrics = bundle["metrics_by_host"].get(hostname, [])
            last_seen = host_metrics[-1]["collected_at"] if host_metrics else None

            server = self.repo.upsert_server(
                hostname=hostname,
                os_type=srv_info["os_type"],
                os_version=srv_info["os_version"],
                ip_address=srv_info["ip_address"],
                environment=srv_info["environment"],
                zabbix_host_id=srv_info["zabbix_host_id"],
                graylog_source=srv_info["graylog_source"],
                last_seen_at=last_seen,
            )
            persisted_servers.append(server)

            for snap in host_metrics:
                self.repo.save_metric_snapshot(server, snap)
                metrics_saved += 1

            for log_entry in bundle["logs_by_host"].get(hostname, []):
                self.repo.save_system_log(server, log_entry)
                logs_saved += 1

        self.repo.session.commit()
        logger.info(
            "simulated_collection_completed",
            servers=len(persisted_servers),
            metrics_saved=metrics_saved,
            logs_saved=logs_saved,
        )
        return {
            "mode": "simulated",
            "servers": len(persisted_servers),
            "metrics_saved": metrics_saved,
            "logs_saved": logs_saved,
        }

    def _collect_live(self, ref_time: datetime) -> dict[str, Any]:
        """Collect last 24h metrics from Zabbix and errors/warnings from Graylog."""
        zbx = self.zabbix_client or ZabbixClient(self.settings)
        glg = self.graylog_client or GraylogClient(self.settings)

        metrics_saved = 0
        logs_saved = 0
        host_map: dict[str, Server] = {}

        hosts = zbx.get_hosts()
        host_ids = [str(h["hostid"]) for h in hosts]
        all_items = zbx.get_host_items(host_ids)
        items_by_host: dict[str, list[dict[str, Any]]] = {}
        for item in all_items:
            items_by_host.setdefault(str(item["hostid"]), []).append(item)

        for host in hosts:
            host_id = str(host["hostid"])
            hostname = str(host.get("host") or host.get("name"))
            inventory = host.get("inventory") or {}
            raw_os = inventory.get("os_full") or inventory.get("os") or ""
            host_items = items_by_host.get(host_id, [])
            os_type = detect_os_type(raw_os, host_items)

            interfaces = host.get("interfaces") or []
            ip_addr = interfaces[0].get("ip") if interfaces else None

            normalized = normalize_zabbix_items(
                hostname=hostname,
                os_type=os_type,
                items=host_items,
                collected_at=ref_time,
            )

            # Determine actual last clock if present
            clocks = [int(i["lastclock"]) for i in host_items if i.get("lastclock") and int(i["lastclock"]) > 0]
            last_seen = datetime.fromtimestamp(max(clocks), tz=timezone.utc) if clocks else None

            server = self.repo.upsert_server(
                hostname=hostname,
                os_type=os_type,
                os_version=raw_os or "unknown",
                ip_address=ip_addr,
                zabbix_host_id=host_id,
                graylog_source=hostname,
                last_seen_at=last_seen,
            )
            host_map[hostname] = server
            self.repo.save_metric_snapshot(server, normalized)
            metrics_saved += 1

        # Collect last 24h logs from Graylog
        raw_logs = glg.search_logs(hours=self.settings.report_lookback_hours)
        for raw_msg in raw_logs:
            norm_log = normalize_graylog_message(raw_msg)
            if norm_log is None:
                continue
            server = host_map.get(norm_log["hostname"]) or self.repo.get_server_by_hostname(
                norm_log["hostname"]
            )
            if server is None:
                server = self.repo.upsert_server(
                    hostname=norm_log["hostname"],
                    os_type=norm_log["os_type"],
                    graylog_source=norm_log["hostname"],
                    last_seen_at=norm_log["logged_at"],
                )
                host_map[norm_log["hostname"]] = server
            self.repo.save_system_log(server, norm_log)
            logs_saved += 1

        self.repo.session.commit()
        logger.info(
            "live_collection_completed",
            servers=len(host_map),
            metrics_saved=metrics_saved,
            logs_saved=logs_saved,
        )
        return {
            "mode": "live",
            "servers": len(host_map),
            "metrics_saved": metrics_saved,
            "logs_saved": logs_saved,
        }


def build_24h_summary_stats(
    metrics: list[MetricSnapshot],
    logs: list[SystemLog],
) -> dict[str, Any]:
    """Use Pandas and NumPy to aggregate 24h metrics and log counts safely with missing data."""
    if not metrics:
        return {
            "cpu_avg_24h": None,
            "cpu_max_24h": None,
            "memory_avg_24h": None,
            "memory_max_24h": None,
            "disk_max_pct": None,
            "network_avg_bps": None,
            "uptime_seconds": None,
            "availability_pct": 0.0,
            "error_count_24h": sum(l.occurrence_count for l in logs if l.severity in ("ERROR", "CRITICAL")),
            "warning_count_24h": sum(l.occurrence_count for l in logs if l.severity == "WARNING"),
        }

    df = pd.DataFrame(
        [
            {
                "cpu": m.cpu_usage_pct,
                "mem": m.memory_usage_pct,
                "disk": m.disk_usage_pct,
                "net_total": (
                    (m.network_in_bps or 0.0) + (m.network_out_bps or 0.0)
                    if (m.network_in_bps is not None or m.network_out_bps is not None)
                    else np.nan
                ),
                "uptime": m.uptime_seconds,
                "available": 1.0 if m.is_available else 0.0,
            }
            for m in metrics
        ]
    )

    def _stat(series: pd.Series, fn: str) -> float | None:
        clean = series.dropna()
        if clean.empty:
            return None
        val = float(getattr(clean, fn)())
        return round(val, 2)

    uptimes = df["uptime"].dropna()
    latest_uptime = int(uptimes.iloc[-1]) if not uptimes.empty else None

    return {
        "cpu_avg_24h": _stat(df["cpu"], "mean"),
        "cpu_max_24h": _stat(df["cpu"], "max"),
        "memory_avg_24h": _stat(df["mem"], "mean"),
        "memory_max_24h": _stat(df["mem"], "max"),
        "disk_max_pct": _stat(df["disk"], "max"),
        "network_avg_bps": _stat(df["net_total"], "mean"),
        "uptime_seconds": latest_uptime,
        "availability_pct": round(float(df["available"].mean() * 100.0), 2),
        "error_count_24h": sum(l.occurrence_count for l in logs if l.severity in ("ERROR", "CRITICAL")),
        "warning_count_24h": sum(l.occurrence_count for l in logs if l.severity == "WARNING"),
    }


def determine_server_status(
    *,
    is_stale: bool,
    findings_severities: list[str],
) -> tuple[str, float]:
    """Compute overall server status ('healthy', 'at_risk', 'critical', 'offline') and risk score."""
    if is_stale:
        return "offline", 95.0

    weights = {"Critical": 40.0, "High": 25.0, "Medium": 12.0, "Low": 5.0}
    score = min(100.0, sum(weights.get(sev, 5.0) for sev in findings_severities))

    if "Critical" in findings_severities:
        return "critical", max(score, 80.0)
    if "High" in findings_severities or "Medium" in findings_severities:
        return "at_risk", max(score, 40.0)
    return "healthy", score


def target_record_date(now: datetime | None = None) -> date:
    """Return UTC date for consolidated health records."""
    return (now or datetime.now(timezone.utc)).date()
