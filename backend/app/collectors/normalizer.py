"""Metric and log normalization across Linux and Windows servers."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any

_DYNAMIC_TOKENS = re.compile(
    r"(\b\d{1,3}(?:\.\d{1,3}){3}\b|\b0x[0-9a-fA-F]+\b|\b[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}\b|\bpid=\d+\b|\[\d+\]|\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b)"
)
_FS_KEY_PATTERN = re.compile(r"vfs\.fs\.(?:size|dependent\.size)\[([^,\]]+),pused\]")


def safe_float(value: Any) -> float | None:
    """Safely convert numeric string/value to float, returning None if missing or invalid."""
    if value is None or value == "":
        return None
    try:
        parsed = float(value)
        if parsed != parsed:  # NaN check
            return None
        return parsed
    except (TypeError, ValueError):
        return None


def safe_int(value: Any) -> int | None:
    """Safely convert value to int, returning None if missing or invalid."""
    parsed = safe_float(value)
    return int(round(parsed)) if parsed is not None else None


def detect_os_type(raw_os: str | None, items: list[dict[str, Any]] | None = None) -> str:
    """Infer normalized operating system ('linux' or 'windows')."""
    text = (raw_os or "").lower()
    if "win" in text:
        return "windows"
    if any(k in text for k in ("linux", "ubuntu", "debian", "centos", "rhel", "rocky", "alma")):
        return "linux"
    for item in items or []:
        key = str(item.get("key_", "")).lower()
        if "perf_counter" in key or "winlog" in key or "c:" in key:
            return "windows"
    return "linux"


def fingerprint_log_message(log_source: str, event_id: str | None, message: str) -> str:
    """Create a stable hash fingerprint for log pattern grouping and deduplication."""
    normalized = _DYNAMIC_TOKENS.sub("<VAR>", message.strip().lower())
    normalized = re.sub(r"\s+", " ", normalized)
    raw = f"{log_source.lower()}|{event_id or ''}|{normalized}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def normalize_zabbix_items(
    *,
    hostname: str,
    os_type: str,
    items: list[dict[str, Any]],
    collected_at: datetime | None = None,
) -> dict[str, Any]:
    """Normalize heterogeneous Linux and Windows Zabbix items into one unified snapshot."""
    ts = collected_at or datetime.now(timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)

    filesystem_usage: dict[str, float] = {}
    failed_services: list[str] = []
    zabbix_forecasts: dict[str, float] = {}

    cpu_pct: float | None = None
    mem_pct: float | None = None
    disk_pct: float | None = None
    disk_read_iops: float | None = None
    disk_write_iops: float | None = None
    net_in_bps: float | None = None
    net_out_bps: float | None = None
    net_err_rate: float | None = None
    running_services: int | None = None
    uptime_seconds: int | None = None
    is_available = True
    load_or_queue: float | None = None

    for item in items:
        key = str(item.get("key_", ""))
        val_raw = item.get("lastvalue")
        val = safe_float(val_raw)

        # Availability
        if key == "agent.ping" or key.startswith("zabbix[host,agent,available]"):
            if val is not None:
                is_available = val >= 1.0
            continue

        # CPU utilization (Linux: system.cpu.util; Windows: perf_counter % Processor Time)
        if key.startswith("system.cpu.util") or "Processor Time" in key:
            if val is not None:
                cpu_pct = round(max(0.0, min(100.0, val)), 2)
            continue

        # Memory utilization (Linux: pavailable -> used = 100 - avail, or pused; Windows: vm.memory.util)
        if key == "vm.memory.size[pavailable]":
            if val is not None:
                mem_pct = round(max(0.0, min(100.0, 100.0 - val)), 2)
            continue
        if key in ("vm.memory.util", "vm.memory.size[pused]") or "Available MBytes" in key:
            if val is not None and key != "perf_counter_en[\\Memory\\Available MBytes]":
                mem_pct = round(max(0.0, min(100.0, val)), 2)
            continue

        # Filesystem usage
        fs_match = _FS_KEY_PATTERN.search(key)
        if fs_match and val is not None:
            mount = fs_match.group(1)
            filesystem_usage[mount] = round(max(0.0, min(100.0, val)), 2)
            continue

        # Zabbix forecast / timeleft functions
        if "timeleft" in key.lower() or "forecast" in key.lower():
            if val is not None:
                zabbix_forecasts[key] = round(val, 2)
            continue

        # Disk I/O
        if "vfs.dev.read" in key or "Disk Reads/sec" in key:
            if val is not None:
                disk_read_iops = round(max(0.0, val), 2)
            continue
        if "vfs.dev.write" in key or "Disk Writes/sec" in key:
            if val is not None:
                disk_write_iops = round(max(0.0, val), 2)
            continue

        # Network traffic & errors
        if key.startswith("net.if.in") or "Bytes Received/sec" in key:
            if val is not None:
                # Zabbix net.if.in is often bytes/sec or bits/sec depending on preprocessor; convert bytes/s if needed
                net_in_bps = round(max(0.0, val), 2)
            continue
        if key.startswith("net.if.out") or "Bytes Sent/sec" in key:
            if val is not None:
                net_out_bps = round(max(0.0, val), 2)
            continue
        if key.startswith("net.if.err") or "Packets Outbound Errors" in key:
            if val is not None:
                net_err_rate = round(max(0.0, val), 4)
            continue

        # Services (Linux systemd / Windows service.info)
        if key == "services.running.count":
            running_services = safe_int(val_raw)
            continue
        if key.startswith("systemd.unit.info[") or key.startswith("service.info["):
            svc_name = key.split("[", 1)[1].split(",", 1)[0].strip("]")
            if val is not None and val != 0:
                failed_services.append(svc_name)
            elif isinstance(val_raw, str) and val_raw.lower() in ("failed", "stopped", "inactive", "6"):
                failed_services.append(svc_name)
            continue

        # Uptime
        if key == "system.uptime":
            uptime_seconds = safe_int(val_raw)
            continue

        # Performance metric (Linux load avg or Windows Processor Queue Length)
        if key.startswith("system.cpu.load") or "Processor Queue Length" in key:
            if val is not None:
                load_or_queue = round(max(0.0, val), 2)
            continue

    if filesystem_usage:
        disk_pct = max(filesystem_usage.values())

    # Compute normalized 0-100 performance score when telemetry exists
    performance_score = compute_performance_score(
        cpu_pct=cpu_pct,
        mem_pct=mem_pct,
        disk_pct=disk_pct,
        load_or_queue=load_or_queue,
        is_available=is_available,
        failed_services_count=len(failed_services),
    )

    return {
        "hostname": hostname,
        "os_type": os_type.lower(),
        "collected_at": ts,
        "cpu_usage_pct": cpu_pct,
        "memory_usage_pct": mem_pct,
        "disk_usage_pct": disk_pct,
        "filesystem_usage": filesystem_usage,
        "disk_read_iops": disk_read_iops,
        "disk_write_iops": disk_write_iops,
        "network_in_bps": net_in_bps,
        "network_out_bps": net_out_bps,
        "network_error_rate": net_err_rate,
        "running_services_count": running_services,
        "failed_services": sorted(set(failed_services)),
        "uptime_seconds": uptime_seconds,
        "is_available": is_available,
        "performance_score": performance_score,
        "source": "zabbix",
        "raw_payload": {
            "load_or_queue": load_or_queue,
            "zabbix_forecasts": zabbix_forecasts,
        },
    }


def compute_performance_score(
    *,
    cpu_pct: float | None,
    mem_pct: float | None,
    disk_pct: float | None,
    load_or_queue: float | None,
    is_available: bool,
    failed_services_count: int = 0,
) -> float | None:
    """Calculate a normalized 0..100 performance health score (100 = optimal)."""
    if not is_available:
        return 0.0
    components: list[float] = []
    if cpu_pct is not None:
        components.append(max(0.0, 100.0 - cpu_pct))
    if mem_pct is not None:
        components.append(max(0.0, 100.0 - mem_pct))
    if disk_pct is not None:
        components.append(max(0.0, 100.0 - disk_pct))
    if not components:
        return None
    score = sum(components) / len(components)
    if load_or_queue is not None and load_or_queue > 4.0:
        score -= min(20.0, (load_or_queue - 4.0) * 3.0)
    if failed_services_count > 0:
        score -= min(30.0, failed_services_count * 15.0)
    return round(max(0.0, min(100.0, score)), 2)


def normalize_graylog_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Normalize a Graylog message from Filebeat or Winlogbeat."""
    hostname = str(msg.get("source") or msg.get("host") or "").strip()
    message_text = str(msg.get("message") or "").strip()
    if not hostname or not message_text:
        return None

    raw_ts = msg.get("timestamp")
    if isinstance(raw_ts, datetime):
        logged_at = raw_ts if raw_ts.tzinfo else raw_ts.replace(tzinfo=timezone.utc)
    elif isinstance(raw_ts, str):
        logged_at = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
    else:
        logged_at = datetime.now(timezone.utc)

    # Determine collector and OS
    if msg.get("winlog_event_id") or msg.get("winlog_channel") or msg.get("winlog_level"):
        os_type = "windows"
        collector = "winlogbeat"
        log_source = str(msg.get("winlog_channel") or "WindowsEventLog")
        event_id = str(msg.get("winlog_event_id")) if msg.get("winlog_event_id") else None
        raw_sev = str(msg.get("winlog_level") or "Error").upper()
        severity = (
            "CRITICAL"
            if raw_sev in ("CRITICAL", "1")
            else "ERROR"
            if raw_sev in ("ERROR", "2")
            else "WARNING"
            if raw_sev in ("WARNING", "3")
            else "INFO"
        )
    else:
        os_type = "linux"
        collector = "filebeat"
        log_source = str(msg.get("syslog_program") or msg.get("log_source") or "syslog")
        event_id = None
        level_num = safe_int(msg.get("level"))
        if level_num is not None:
            severity = (
                "CRITICAL"
                if level_num <= 2
                else "ERROR"
                if level_num == 3
                else "WARNING"
                if level_num == 4
                else "INFO"
            )
        else:
            severity = str(msg.get("severity") or "ERROR").upper()

    return {
        "hostname": hostname,
        "os_type": os_type,
        "source_collector": collector,
        "log_source": log_source,
        "severity": severity,
        "event_id": event_id,
        "message": message_text,
        "fingerprint": fingerprint_log_message(log_source, event_id, message_text),
        "occurrence_count": int(msg.get("occurrence_count", 1)),
        "logged_at": logged_at,
    }
