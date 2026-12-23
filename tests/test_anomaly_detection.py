"""Unit tests for deterministic rule-based, baseline, forecast, and log anomaly detection."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from backend.app.collectors.normalizer import fingerprint_log_message
from backend.app.core.config import Settings
from backend.app.detection.engine import AnomalyDetector
from backend.app.models.entities import MetricSnapshot, Server, SystemLog


def _make_snapshot(
    *,
    hostname: str,
    ts: datetime,
    cpu: float = 30.0,
    mem: float = 50.0,
    disk: float = 40.0,
    read_iops: float = 100.0,
    write_iops: float = 100.0,
    net_err: float = 0.0001,
    failed_services: list[str] | None = None,
    raw_payload: dict | None = None,
) -> MetricSnapshot:
    return MetricSnapshot(
        server_id=1,
        hostname=hostname,
        collected_at=ts,
        cpu_usage_pct=cpu,
        memory_usage_pct=mem,
        disk_usage_pct=disk,
        filesystem_usage={"/": disk},
        disk_read_iops=read_iops,
        disk_write_iops=write_iops,
        network_in_bps=1_000_000.0,
        network_out_bps=1_000_000.0,
        network_error_rate=net_err,
        running_services_count=20,
        failed_services=failed_services or [],
        uptime_seconds=100_000,
        is_available=True,
        performance_score=80.0,
        source="simulated",
        raw_payload=raw_payload or {},
    )


def test_rule_based_and_baseline_and_forecast_detection(test_settings: Settings):
    now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    server = Server(id=1, hostname="linux-db-01", os_type="linux", last_seen_at=now)

    # 20 hours of steady baseline followed by sudden CPU spike + climbing disk + failed service + high IOPS
    metrics = []
    for h in range(20, 0, -1):
        ts = now - timedelta(hours=h)
        is_recent = h <= 2
        metrics.append(
            _make_snapshot(
                hostname="linux-db-01",
                ts=ts,
                cpu=94.0 if is_recent else 35.0 + (h % 3),
                mem=93.0 if is_recent else 55.0,
                disk=75.0 + (20 - h) * 0.4,  # rises to 83.0 (< 85) -> linear forecast triggers
                read_iops=1500.0 if is_recent else 200.0,
                write_iops=800.0 if is_recent else 200.0,
                net_err=0.05 if is_recent else 0.0001,
                failed_services=["postgresql.service"] if h == 1 else [],
            )
        )

    detector = AnomalyDetector(test_settings)
    findings, is_stale = detector.analyze_server(
        server=server,
        metrics=metrics,
        logs_24h=[],
        logs_prev_week=[],
        now=now,
    )

    assert is_stale is False
    methods = {f.detection_method for f in findings}
    sources = {f.metric_or_source for f in findings}

    assert "rule_based" in methods
    assert "historical_baseline" in methods
    assert "predictive_forecast" in methods
    assert "cpu.utilization" in sources
    assert "memory.utilization" in sources
    assert "services.failed" in sources
    assert "disk.iops" in sources
    assert "network.error_rate" in sources
    assert any(f.is_forecast and "ESTIMATE" in f.evidence for f in findings)


def test_stale_host_detection(test_settings: Settings):
    now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    server = Server(
        id=2,
        hostname="linux-cache-01",
        os_type="linux",
        last_seen_at=now - timedelta(hours=2),
    )
    detector = AnomalyDetector(test_settings)
    findings, is_stale = detector.analyze_server(
        server=server,
        metrics=[],
        logs_24h=[],
        logs_prev_week=[],
        now=now,
    )
    assert is_stale is True
    assert any(f.detection_method == "stale_host" and f.severity == "Critical" for f in findings)


def test_log_analysis_recurring_new_and_spike(test_settings: Settings):
    now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    server = Server(id=3, hostname="win-app-01", os_type="windows", last_seen_at=now)

    fp_recurring = fingerprint_log_message("Application", "5002", "AppPool fatal error")
    fp_new = fingerprint_log_message("System", "7034", "W3SVC terminated unexpectedly")

    logs_prev_week = [
        SystemLog(
            server_id=3,
            hostname="win-app-01",
            os_type="windows",
            source_collector="winlogbeat",
            log_source="Application",
            severity="ERROR",
            event_id="5002",
            message="AppPool fatal error",
            fingerprint=fp_recurring,
            occurrence_count=2,
            logged_at=now - timedelta(days=3),
        )
    ]
    logs_24h = [
        SystemLog(
            server_id=3,
            hostname="win-app-01",
            os_type="windows",
            source_collector="winlogbeat",
            log_source="Application",
            severity="ERROR",
            event_id="5002",
            message="AppPool fatal error",
            fingerprint=fp_recurring,
            occurrence_count=8,
            logged_at=now - timedelta(hours=2),
        ),
        SystemLog(
            server_id=3,
            hostname="win-app-01",
            os_type="windows",
            source_collector="winlogbeat",
            log_source="System",
            severity="CRITICAL",
            event_id="7034",
            message="W3SVC terminated unexpectedly",
            fingerprint=fp_new,
            occurrence_count=1,
            logged_at=now - timedelta(hours=1),
        ),
    ]

    detector = AnomalyDetector(test_settings)
    findings, _ = detector.analyze_server(
        server=server,
        metrics=[],
        logs_24h=logs_24h,
        logs_prev_week=logs_prev_week,
        now=now,
    )

    sources = {f.metric_or_source for f in findings}
    assert "logs.Application" in sources
    assert "logs.spike[Application]" in sources
    assert "logs.new_pattern[System]" in sources
