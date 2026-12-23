"""Deterministic Linux & Windows server telemetry simulator for local prototype & E2E demos."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from backend.app.collectors.normalizer import (
    compute_performance_score,
    fingerprint_log_message,
)


def generate_simulated_fleet(now: datetime | None = None) -> dict[str, Any]:
    """Generate 7 days + 24 hours of realistic Linux and Windows server metrics and logs.

    Includes:
    - linux-web-01: Healthy baseline
    - linux-db-01: High CPU spike + disk trending toward 85%+ (Zabbix timeleft forecast) + failed nginx/postgres check
    - linux-cache-01: Stopped reporting (stale host > 30 mins ago)
    - win-ad-01: Healthy Windows Domain Controller
    - win-app-01: High memory + failed Windows service (W3SVC) + recurring Windows Event Log errors
    - win-sql-01: High disk I/O + network error rate spike + disk already > 85% + new error pattern
    """
    ref_time = (now or datetime.now(timezone.utc)).replace(second=0, microsecond=0)

    servers = [
        {
            "hostname": "linux-web-01",
            "os_type": "linux",
            "os_version": "Ubuntu 24.04 LTS",
            "ip_address": "10.20.1.11",
            "environment": "production",
            "zabbix_host_id": "10101",
            "graylog_source": "linux-web-01",
        },
        {
            "hostname": "linux-db-01",
            "os_type": "linux",
            "os_version": "RHEL 9.4",
            "ip_address": "10.20.1.12",
            "environment": "production",
            "zabbix_host_id": "10102",
            "graylog_source": "linux-db-01",
        },
        {
            "hostname": "linux-cache-01",
            "os_type": "linux",
            "os_version": "Ubuntu 24.04 LTS",
            "ip_address": "10.20.1.13",
            "environment": "production",
            "zabbix_host_id": "10103",
            "graylog_source": "linux-cache-01",
        },
        {
            "hostname": "win-ad-01",
            "os_type": "windows",
            "os_version": "Windows Server 2022 Datacenter",
            "ip_address": "10.20.2.21",
            "environment": "production",
            "zabbix_host_id": "10201",
            "graylog_source": "win-ad-01",
        },
        {
            "hostname": "win-app-01",
            "os_type": "windows",
            "os_version": "Windows Server 2022 Standard",
            "ip_address": "10.20.2.22",
            "environment": "production",
            "zabbix_host_id": "10202",
            "graylog_source": "win-app-01",
        },
        {
            "hostname": "win-sql-01",
            "os_type": "windows",
            "os_version": "Windows Server 2019 Datacenter",
            "ip_address": "10.20.2.23",
            "environment": "production",
            "zabbix_host_id": "10203",
            "graylog_source": "win-sql-01",
        },
    ]

    metrics_by_host: dict[str, list[dict[str, Any]]] = {}
    logs_by_host: dict[str, list[dict[str, Any]]] = {}

    # Generate 7 days (168 hours) of hourly snapshots so baseline + predictive models have full history
    for srv in servers:
        hostname = srv["hostname"]
        os_type = srv["os_type"]
        host_metrics: list[dict[str, Any]] = []

        # Stale host stopped reporting 3 hours ago
        max_offset = 3 if hostname == "linux-cache-01" else 0

        for hours_ago in range(167, max_offset - 1, -1):
            ts = ref_time - timedelta(hours=hours_ago)
            is_recent_24h = hours_ago < 24
            is_latest = hours_ago == max_offset

            if hostname == "linux-web-01":
                cpu = 28.0 + (hours_ago % 6) * 2.0
                mem = 52.0 + (hours_ago % 4) * 1.5
                disk = 44.0 + (168 - hours_ago) * 0.01
                fs = {"/": round(disk, 2), "/var/log": 38.0}
                read_iops, write_iops = 180.0, 210.0
                net_in, net_out, net_err = 14_500_000.0, 19_200_000.0, 0.0005
                failed_svcs = []
                load_q = 0.85

            elif hostname == "linux-db-01":
                # Baseline CPU ~42%, suddenly spikes >92% in last 4 hours; disk growing toward 85%
                cpu = 93.5 if hours_ago < 4 else 42.0 + (hours_ago % 5) * 2.0
                mem = 81.0 if hours_ago < 6 else 65.0
                disk = 70.0 + (168 - hours_ago) * 0.085  # ~84.2% now, clearly climbing toward 85%
                fs = {"/": 54.0, "/var/lib/postgresql": round(disk, 2)}
                read_iops = 1450.0 if is_recent_24h else 650.0
                write_iops = 920.0 if is_recent_24h else 400.0
                net_in, net_out, net_err = 32_000_000.0, 28_000_000.0, 0.001
                failed_svcs = ["pgbouncer.service"] if is_latest else []
                load_q = 7.4 if hours_ago < 4 else 1.6

            elif hostname == "linux-cache-01":
                cpu = 22.0 + (hours_ago % 3) * 1.5
                mem = 48.0
                disk = 35.0
                fs = {"/": 35.0}
                read_iops, write_iops = 90.0, 110.0
                net_in, net_out, net_err = 8_000_000.0, 8_500_000.0, 0.0002
                failed_svcs = []
                load_q = 0.45

            elif hostname == "win-ad-01":
                cpu = 24.0 + (hours_ago % 4) * 1.8
                mem = 58.0 + (hours_ago % 3) * 1.0
                disk = 49.0 + (168 - hours_ago) * 0.005
                fs = {"C:": round(disk, 2)}
                read_iops, write_iops = 150.0, 190.0
                net_in, net_out, net_err = 9_500_000.0, 11_000_000.0, 0.0003
                failed_svcs = []
                load_q = 1.0

            elif hostname == "win-app-01":
                # Memory spike (94%) + W3SVC failed
                cpu = 68.0 if is_recent_24h else 45.0
                mem = 94.2 if hours_ago < 5 else 64.0
                disk = 72.0 + (168 - hours_ago) * 0.02
                fs = {"C:": round(disk, 2), "D:": 61.0}
                read_iops, write_iops = 480.0, 520.0
                net_in, net_out, net_err = 21_000_000.0, 18_500_000.0, 0.002
                failed_svcs = ["W3SVC"] if hours_ago < 2 else []
                load_q = 3.2

            else:  # win-sql-01
                # Disk > 85% (89.4%), high Disk I/O (>2600 total IOPS), network errors 0.045
                cpu = 78.5 if is_recent_24h else 55.0
                mem = 84.0 if is_recent_24h else 74.0
                disk = 82.0 + (168 - hours_ago) * 0.045  # reaches ~89.5%
                fs = {"C:": 62.0, "E:": round(disk, 2)}
                read_iops = 1850.0 if hours_ago < 6 else 700.0
                write_iops = 1120.0 if hours_ago < 6 else 450.0
                net_in, net_out = 45_000_000.0, 41_000_000.0
                net_err = 0.045 if hours_ago < 4 else 0.001
                failed_svcs = []
                load_q = 5.1 if hours_ago < 6 else 1.9

            perf_score = compute_performance_score(
                cpu_pct=cpu,
                mem_pct=mem,
                disk_pct=disk,
                load_or_queue=load_q,
                is_available=True,
                failed_services_count=len(failed_svcs),
            )

            raw_extra: dict[str, Any] = {"load_or_queue": load_q}
            if hostname == "linux-db-01" and is_latest:
                raw_extra["zabbix_forecasts"] = {
                    "vfs.fs.size[/var/lib/postgresql,pused].timeleft[7d,,85]": 8.0 * 3600.0
                }

            host_metrics.append(
                {
                    "hostname": hostname,
                    "os_type": os_type,
                    "collected_at": ts,
                    "cpu_usage_pct": round(cpu, 2),
                    "memory_usage_pct": round(mem, 2),
                    "disk_usage_pct": round(disk, 2),
                    "filesystem_usage": fs,
                    "disk_read_iops": read_iops,
                    "disk_write_iops": write_iops,
                    "network_in_bps": net_in,
                    "network_out_bps": net_out,
                    "network_error_rate": net_err,
                    "running_services_count": 42 if os_type == "linux" else 88,
                    "failed_services": failed_svcs,
                    "uptime_seconds": 86400 * 18 - hours_ago * 3600,
                    "is_available": True,
                    "performance_score": perf_score,
                    "source": "simulated",
                    "raw_payload": raw_extra,
                }
            )

        metrics_by_host[hostname] = host_metrics
        logs_by_host[hostname] = _generate_host_logs(hostname, os_type, ref_time)

    return {
        "generated_at": ref_time,
        "servers": servers,
        "metrics_by_host": metrics_by_host,
        "logs_by_host": logs_by_host,
    }


def _generate_host_logs(
    hostname: str, os_type: str, ref_time: datetime
) -> list[dict[str, Any]]:
    """Build realistic 24h and prior-week logs for anomaly log-analysis rules."""
    entries: list[dict[str, Any]] = []

    def add_log(
        hours_ago: int,
        collector: str,
        log_source: str,
        severity: str,
        message: str,
        event_id: str | None = None,
        count: int = 1,
    ) -> None:
        ts = ref_time - timedelta(hours=hours_ago, minutes=5)
        entries.append(
            {
                "hostname": hostname,
                "os_type": os_type,
                "source_collector": collector,
                "log_source": log_source,
                "severity": severity,
                "event_id": event_id,
                "message": message,
                "fingerprint": fingerprint_log_message(log_source, event_id, message),
                "occurrence_count": count,
                "logged_at": ts,
            }
        )

    if hostname == "linux-web-01":
        add_log(4, "filebeat", "nginx", "WARNING", "upstream response buffered to temporary file")
    elif hostname == "linux-db-01":
        # Prior week baseline: 2 errors; Last 24h: 10 repeated errors + new pattern
        add_log(150, "filebeat", "postgresql", "ERROR", "connection pool exhausted for role app_rw", count=2)
        for h in (2, 3, 5, 7, 9):
            add_log(h, "filebeat", "postgresql", "ERROR", "connection pool exhausted for role app_rw", count=2)
        add_log(1, "filebeat", "systemd", "CRITICAL", "pgbouncer.service: Main process exited, code=exited, status=1/FAILURE")
    elif hostname == "win-app-01":
        add_log(148, "winlogbeat", "Application", "ERROR", "Application pool DefaultAppPool experienced a fatal communication error", event_id="5002", count=1)
        for h in (1, 2, 4, 6):
            add_log(h, "winlogbeat", "Application", "ERROR", "Application pool DefaultAppPool experienced a fatal communication error", event_id="5002", count=2)
        add_log(1, "winlogbeat", "System", "CRITICAL", "The World Wide Web Publishing Service (W3SVC) terminated unexpectedly", event_id="7034")
    elif hostname == "win-sql-01":
        add_log(3, "winlogbeat", "System", "ERROR", "The IO operation at logical block address 0x4f2a for Disk 1 was retried", event_id="153", count=6)
        add_log(2, "winlogbeat", "Application", "ERROR", "SQL Server detected a fatal I/O latency delay on drive E:", event_id="833", count=4)

    return entries
