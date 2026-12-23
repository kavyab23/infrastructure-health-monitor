"""Tests for Linux/Windows metric normalization, log normalization, and missing data handling."""

from __future__ import annotations

from datetime import datetime, timezone

from backend.app.collectors.normalizer import (
    detect_os_type,
    normalize_graylog_message,
    normalize_zabbix_items,
)


def test_normalize_linux_zabbix_metrics():
    items = [
        {"key_": "agent.ping", "lastvalue": "1"},
        {"key_": "system.cpu.util", "lastvalue": "64.25"},
        {"key_": "vm.memory.size[pavailable]", "lastvalue": "22.5"},
        {"key_": "vfs.fs.size[/,pused]", "lastvalue": "51.2"},
        {"key_": "vfs.fs.size[/var/log,pused]", "lastvalue": "88.4"},
        {"key_": "vfs.dev.read.rate[sda]", "lastvalue": "450"},
        {"key_": "vfs.dev.write.rate[sda]", "lastvalue": "310"},
        {"key_": "net.if.in[eth0]", "lastvalue": "1200000"},
        {"key_": "net.if.out[eth0]", "lastvalue": "950000"},
        {"key_": "net.if.err[eth0]", "lastvalue": "0.001"},
        {"key_": "systemd.unit.info[nginx.service,ActiveState]", "lastvalue": "1"},
        {"key_": "services.running.count", "lastvalue": "39"},
        {"key_": "system.uptime", "lastvalue": "864000"},
        {"key_": "system.cpu.load[all,avg1]", "lastvalue": "1.8"},
    ]
    snap = normalize_zabbix_items(
        hostname="linux-web-01",
        os_type=detect_os_type("Ubuntu 24.04 LTS", items),
        items=items,
        collected_at=datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc),
    )

    assert snap["os_type"] == "linux"
    assert snap["cpu_usage_pct"] == 64.25
    assert snap["memory_usage_pct"] == 77.5
    assert snap["disk_usage_pct"] == 88.4
    assert snap["filesystem_usage"] == {"/": 51.2, "/var/log": 88.4}
    assert snap["disk_read_iops"] == 450.0
    assert snap["disk_write_iops"] == 310.0
    assert snap["failed_services"] == ["nginx.service"]
    assert snap["running_services_count"] == 39
    assert snap["uptime_seconds"] == 864000
    assert snap["is_available"] is True
    assert snap["performance_score"] is not None


def test_normalize_windows_zabbix_metrics():
    items = [
        {"key_": "agent.ping", "lastvalue": "1"},
        {"key_": r"perf_counter_en[\Processor(_Total)\% Processor Time]", "lastvalue": "82.1"},
        {"key_": "vm.memory.util", "lastvalue": "91.4"},
        {"key_": "vfs.fs.size[C:,pused]", "lastvalue": "74.0"},
        {"key_": "vfs.fs.size[E:,pused]", "lastvalue": "86.5"},
        {"key_": r"perf_counter_en[\PhysicalDisk(_Total)\Disk Reads/sec]", "lastvalue": "1100"},
        {"key_": r"perf_counter_en[\PhysicalDisk(_Total)\Disk Writes/sec]", "lastvalue": "950"},
        {"key_": r"perf_counter_en[\Network Interface(*)\Bytes Received/sec]", "lastvalue": "5000000"},
        {"key_": r"perf_counter_en[\Network Interface(*)\Bytes Sent/sec]", "lastvalue": "4500000"},
        {"key_": "service.info[W3SVC,state]", "lastvalue": "stopped"},
        {"key_": "system.uptime", "lastvalue": "432000"},
        {"key_": r"perf_counter_en[\System\Processor Queue Length]", "lastvalue": "6.0"},
    ]
    snap = normalize_zabbix_items(
        hostname="win-app-01",
        os_type=detect_os_type("Windows Server 2022", items),
        items=items,
    )

    assert snap["os_type"] == "windows"
    assert snap["cpu_usage_pct"] == 82.1
    assert snap["memory_usage_pct"] == 91.4
    assert snap["disk_usage_pct"] == 86.5
    assert snap["failed_services"] == ["W3SVC"]
    assert snap["is_available"] is True


def test_normalize_missing_and_unavailable_data():
    items = [
        {"key_": "agent.ping", "lastvalue": "0"},
        {"key_": "system.cpu.util", "lastvalue": ""},
        {"key_": "vm.memory.size[pavailable]", "lastvalue": "not-a-number"},
    ]
    snap = normalize_zabbix_items(hostname="linux-down-01", os_type="linux", items=items)

    assert snap["is_available"] is False
    assert snap["cpu_usage_pct"] is None
    assert snap["memory_usage_pct"] is None
    assert snap["disk_usage_pct"] is None
    assert snap["performance_score"] == 0.0


def test_normalize_graylog_filebeat_and_winlogbeat():
    linux_msg = normalize_graylog_message(
        {
            "source": "linux-db-01",
            "syslog_program": "postgresql",
            "level": 3,
            "message": "connection pool exhausted pid=4312 from 10.20.1.55",
            "timestamp": "2026-12-10T08:00:00.000Z",
        }
    )
    win_msg = normalize_graylog_message(
        {
            "source": "win-sql-01",
            "winlog_channel": "System",
            "winlog_event_id": 153,
            "winlog_level": "Error",
            "message": "The IO operation at logical block address 0x4f2a for Disk 1 was retried",
            "timestamp": "2026-12-10T08:05:00.000Z",
        }
    )

    assert linux_msg is not None
    assert linux_msg["source_collector"] == "filebeat"
    assert linux_msg["severity"] == "ERROR"
    assert win_msg is not None
    assert win_msg["source_collector"] == "winlogbeat"
    assert win_msg["event_id"] == "153"
    assert normalize_graylog_message({"source": "", "message": "empty"}) is None
