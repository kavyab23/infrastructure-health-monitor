"""Deterministic anomaly detection engine (rule-based, baseline, forecast, and log analysis)."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any

import numpy as np

from backend.app.core.config import Settings
from backend.app.models.entities import MetricSnapshot, Server, SystemLog
from backend.app.schemas.api_schemas import AnomalyFindingSchema, SeverityLevel


def _make_fingerprint(hostname: str, method: str, metric_or_source: str) -> str:
    raw = f"{hostname}|{method}|{metric_or_source}".lower()
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class AnomalyDetector:
    """Runs deterministic anomaly checks before any LLM involvement."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def analyze_server(
        self,
        *,
        server: Server,
        metrics: list[MetricSnapshot],
        logs_24h: list[SystemLog],
        logs_prev_week: list[SystemLog],
        now: datetime | None = None,
    ) -> tuple[list[AnomalyFindingSchema], bool]:
        """Run all deterministic detectors for a single server.

        Returns (findings, is_stale).
        """
        ref_time = _ensure_utc(now) or datetime.now(timezone.utc)
        findings: list[AnomalyFindingSchema] = []

        # 0. Stale host / stopped reporting check
        last_seen = _ensure_utc(server.last_seen_at)
        is_stale = False
        if last_seen is None:
            is_stale = True
            findings.append(
                self._finding(
                    hostname=server.hostname,
                    metric_or_source="agent.heartbeat",
                    current_value="No telemetry received",
                    expected_baseline=f"Heartbeat within {self.settings.stale_host_minutes} minutes",
                    detection_method="stale_host",
                    severity="Critical",
                    ts=ref_time,
                    evidence=f"Host {server.hostname} ({server.os_type}) has never reported telemetry.",
                    recommended_action="Verify Zabbix Agent 2 service status, firewall rules (port 10050/10051), and host power state.",
                )
            )
        else:
            age_minutes = (ref_time - last_seen).total_seconds() / 60.0
            if age_minutes > self.settings.stale_host_minutes:
                is_stale = True
                findings.append(
                    self._finding(
                        hostname=server.hostname,
                        metric_or_source="agent.heartbeat",
                        current_value=f"Last seen {age_minutes:.1f} minutes ago",
                        expected_baseline=f"<= {self.settings.stale_host_minutes} minutes",
                        detection_method="stale_host",
                        severity="Critical",
                        ts=ref_time,
                        evidence=(
                            f"Host {server.hostname} stopped reporting at {last_seen.isoformat()} "
                            f"({age_minutes:.1f} minutes stale)."
                        ),
                        recommended_action="Check host connectivity, Zabbix Agent 2 daemon/service, and network reachability.",
                    )
                )

        if metrics:
            ordered = sorted(metrics, key=lambda m: m.collected_at)
            latest = ordered[-1]
            latest_ts = _ensure_utc(latest.collected_at) or ref_time

            findings.extend(self._rule_based_checks(server, latest, latest_ts))
            findings.extend(self._historical_baseline_checks(server, ordered, latest_ts))
            findings.extend(self._predictive_disk_checks(server, ordered, latest, latest_ts))

        findings.extend(self._log_analysis_checks(server, logs_24h, logs_prev_week, ref_time))
        return findings, is_stale

    def _rule_based_checks(
        self, server: Server, latest: MetricSnapshot, ts: datetime
    ) -> list[AnomalyFindingSchema]:
        findings: list[AnomalyFindingSchema] = []

        if not latest.is_available:
            findings.append(
                self._finding(
                    hostname=server.hostname,
                    metric_or_source="system.availability",
                    current_value="0 (unavailable)",
                    expected_baseline="1 (available)",
                    detection_method="rule_based",
                    severity="Critical",
                    ts=ts,
                    evidence=f"Zabbix agent ping returned unavailable for {server.hostname}.",
                    recommended_action="Inspect host reachability and Zabbix Agent 2 process health.",
                )
            )

        # CPU thresholds
        if latest.cpu_usage_pct is not None:
            if latest.cpu_usage_pct >= self.settings.cpu_critical_threshold:
                findings.append(
                    self._finding(
                        hostname=server.hostname,
                        metric_or_source="cpu.utilization",
                        current_value=f"{latest.cpu_usage_pct:.1f}%",
                        expected_baseline=f"< {self.settings.cpu_warning_threshold:.1f}%",
                        detection_method="rule_based",
                        severity="Critical",
                        ts=ts,
                        evidence=f"CPU utilization reached {latest.cpu_usage_pct:.1f}%, exceeding critical threshold ({self.settings.cpu_critical_threshold:.1f}%).",
                        recommended_action="Identify top CPU-consuming processes and check for runaway threads or resource contention.",
                    )
                )
            elif latest.cpu_usage_pct >= self.settings.cpu_warning_threshold:
                findings.append(
                    self._finding(
                        hostname=server.hostname,
                        metric_or_source="cpu.utilization",
                        current_value=f"{latest.cpu_usage_pct:.1f}%",
                        expected_baseline=f"< {self.settings.cpu_warning_threshold:.1f}%",
                        detection_method="rule_based",
                        severity="High",
                        ts=ts,
                        evidence=f"CPU utilization reached {latest.cpu_usage_pct:.1f}%, exceeding warning threshold ({self.settings.cpu_warning_threshold:.1f}%).",
                        recommended_action="Review workload trends and CPU-heavy services.",
                    )
                )

        # Memory thresholds
        if latest.memory_usage_pct is not None:
            if latest.memory_usage_pct >= self.settings.memory_critical_threshold:
                findings.append(
                    self._finding(
                        hostname=server.hostname,
                        metric_or_source="memory.utilization",
                        current_value=f"{latest.memory_usage_pct:.1f}%",
                        expected_baseline=f"< {self.settings.memory_warning_threshold:.1f}%",
                        detection_method="rule_based",
                        severity="Critical",
                        ts=ts,
                        evidence=f"Memory utilization reached {latest.memory_usage_pct:.1f}% (critical >= {self.settings.memory_critical_threshold:.1f}%).",
                        recommended_action="Investigate memory leaks, cache pressure, and OOM risk.",
                    )
                )
            elif latest.memory_usage_pct >= self.settings.memory_warning_threshold:
                findings.append(
                    self._finding(
                        hostname=server.hostname,
                        metric_or_source="memory.utilization",
                        current_value=f"{latest.memory_usage_pct:.1f}%",
                        expected_baseline=f"< {self.settings.memory_warning_threshold:.1f}%",
                        detection_method="rule_based",
                        severity="High",
                        ts=ts,
                        evidence=f"Memory utilization reached {latest.memory_usage_pct:.1f}% (warning >= {self.settings.memory_warning_threshold:.1f}%).",
                        recommended_action="Monitor top memory processes and verify swap/pagefile usage.",
                    )
                )

        # Disk utilization (> 85% critical)
        fs_map = latest.filesystem_usage or (
            {"root": latest.disk_usage_pct} if latest.disk_usage_pct is not None else {}
        )
        for mount, pct in fs_map.items():
            if pct >= self.settings.disk_critical_threshold:
                findings.append(
                    self._finding(
                        hostname=server.hostname,
                        metric_or_source=f"disk.usage[{mount}]",
                        current_value=f"{pct:.1f}%",
                        expected_baseline=f"< {self.settings.disk_critical_threshold:.1f}%",
                        detection_method="rule_based",
                        severity="Critical",
                        ts=ts,
                        evidence=f"Filesystem {mount} utilization is {pct:.1f}% (>= {self.settings.disk_critical_threshold:.1f}%).",
                        recommended_action="Archive or rotate old logs/temp files and plan volume expansion.",
                    )
                )
            elif pct >= self.settings.disk_warning_threshold:
                findings.append(
                    self._finding(
                        hostname=server.hostname,
                        metric_or_source=f"disk.usage[{mount}]",
                        current_value=f"{pct:.1f}%",
                        expected_baseline=f"< {self.settings.disk_warning_threshold:.1f}%",
                        detection_method="rule_based",
                        severity="Medium",
                        ts=ts,
                        evidence=f"Filesystem {mount} utilization is {pct:.1f}% (warning >= {self.settings.disk_warning_threshold:.1f}%).",
                        recommended_action="Audit large directories on this mount and verify log rotation.",
                    )
                )

        # Failed services
        if latest.failed_services:
            svc_list = ", ".join(latest.failed_services)
            findings.append(
                self._finding(
                    hostname=server.hostname,
                    metric_or_source="services.failed",
                    current_value=f"{len(latest.failed_services)} stopped ({svc_list})",
                    expected_baseline="0 failed critical services",
                    detection_method="rule_based",
                    severity="Critical",
                    ts=ts,
                    evidence=f"Critical service(s) stopped on {server.hostname} ({server.os_type}): {svc_list}.",
                    recommended_action="Inspect service journal/Event Viewer logs before manually approving a restart.",
                )
            )

        # High Disk I/O
        total_iops = (latest.disk_read_iops or 0.0) + (latest.disk_write_iops or 0.0)
        if total_iops > self.settings.disk_io_warning_iops:
            findings.append(
                self._finding(
                    hostname=server.hostname,
                    metric_or_source="disk.iops",
                    current_value=f"{total_iops:.0f} IOPS (R:{latest.disk_read_iops or 0:.0f}/W:{latest.disk_write_iops or 0:.0f})",
                    expected_baseline=f"<= {self.settings.disk_io_warning_iops:.0f} IOPS",
                    detection_method="rule_based",
                    severity="High",
                    ts=ts,
                    evidence=f"Combined disk read/write IOPS ({total_iops:.0f}) exceeds threshold ({self.settings.disk_io_warning_iops:.0f}).",
                    recommended_action="Check storage latency, database queries, and backup jobs causing disk I/O bottlenecks.",
                )
            )

        # Network abnormalities
        if (
            latest.network_error_rate is not None
            and latest.network_error_rate > self.settings.network_error_rate_threshold
        ):
            findings.append(
                self._finding(
                    hostname=server.hostname,
                    metric_or_source="network.error_rate",
                    current_value=f"{latest.network_error_rate:.4f}",
                    expected_baseline=f"<= {self.settings.network_error_rate_threshold:.4f}",
                    detection_method="rule_based",
                    severity="High",
                    ts=ts,
                    evidence=f"Network packet error/drop rate is {latest.network_error_rate:.4f} (> {self.settings.network_error_rate_threshold:.4f}).",
                    recommended_action="Inspect NIC duplex/link errors, switch port health, and packet drops.",
                )
            )

        return findings

    def _historical_baseline_checks(
        self, server: Server, ordered: list[MetricSnapshot], ts: datetime
    ) -> list[AnomalyFindingSchema]:
        findings: list[AnomalyFindingSchema] = []
        if len(ordered) < 12:
            return findings

        # Compare latest window (last 3 samples) against historical baseline (earlier samples)
        baseline_samples = ordered[:-3]
        recent_samples = ordered[-3:]

        for field, label, min_delta in (
            ("cpu_usage_pct", "cpu.baseline_deviation", 20.0),
            ("memory_usage_pct", "memory.baseline_deviation", 15.0),
            ("disk_usage_pct", "disk.baseline_deviation", 10.0),
        ):
            hist_vals = [getattr(m, field) for m in baseline_samples if getattr(m, field) is not None]
            rec_vals = [getattr(m, field) for m in recent_samples if getattr(m, field) is not None]
            if len(hist_vals) < 6 or not rec_vals:
                continue

            hist_arr = np.array(hist_vals, dtype=float)
            mean = float(np.mean(hist_arr))
            std = float(np.std(hist_arr))
            current = float(rec_vals[-1])
            effective_std = max(std, 2.0)
            z_score = (current - mean) / effective_std

            if z_score >= self.settings.baseline_zscore_threshold and (current - mean) >= min_delta:
                findings.append(
                    self._finding(
                        hostname=server.hostname,
                        metric_or_source=label,
                        current_value=f"{current:.1f}% (z={z_score:.2f})",
                        expected_baseline=f"{mean:.1f}% +/- {std:.1f}%",
                        detection_method="historical_baseline",
                        severity="High" if z_score >= 3.5 else "Medium",
                        ts=ts,
                        evidence=(
                            f"Sudden deviation in {label}: current {current:.1f}% vs historical baseline "
                            f"mean {mean:.1f}% (z-score {z_score:.2f} >= {self.settings.baseline_zscore_threshold})."
                        ),
                        recommended_action=f"Investigate recent deployments, traffic spikes, or tasks explaining {label} shift.",
                    )
                )

        return findings

    def _predictive_disk_checks(
        self,
        server: Server,
        ordered: list[MetricSnapshot],
        latest: MetricSnapshot,
        ts: datetime,
    ) -> list[AnomalyFindingSchema]:
        findings: list[AnomalyFindingSchema] = []
        crit_pct = self.settings.disk_critical_threshold

        # 1. Zabbix forecast/timeleft items when provided
        zbx_forecasts = (latest.raw_payload or {}).get("zabbix_forecasts") or {}
        for key, seconds_left in zbx_forecasts.items():
            if seconds_left is not None and 0 < float(seconds_left) <= 72 * 3600:
                hours_left = float(seconds_left) / 3600.0
                findings.append(
                    self._finding(
                        hostname=server.hostname,
                        metric_or_source=f"disk.forecast[{key}]",
                        current_value=f"[ESTIMATE] ~{hours_left:.1f}h until {crit_pct:.0f}%",
                        expected_baseline=f"> 72h runway below {crit_pct:.0f}%",
                        detection_method="predictive_forecast",
                        severity="High" if hours_left <= 24 else "Medium",
                        ts=ts,
                        is_forecast=True,
                        evidence=(
                            f"[ESTIMATE] Zabbix timeleft function ({key}) estimates disk threshold "
                            f"{crit_pct:.0f}% will be reached in ~{hours_left:.1f} hours."
                        ),
                        recommended_action="Proactively clean old logs/snapshots or schedule storage expansion before exhaustion.",
                    )
                )
                return findings

        # 2. Fallback linear trend estimate using historical disk snapshots
        disk_points = [
            (_ensure_utc(m.collected_at).timestamp(), m.disk_usage_pct)
            for m in ordered
            if m.disk_usage_pct is not None and m.collected_at is not None
        ]
        if len(disk_points) < 6:
            return findings

        current_disk = disk_points[-1][1]
        if current_disk >= crit_pct:
            return findings  # Already flagged by rule-based check

        times_hours = np.array([(t - disk_points[0][0]) / 3600.0 for t, _ in disk_points], dtype=float)
        values = np.array([v for _, v in disk_points], dtype=float)
        if np.ptp(times_hours) < 1.0:
            return findings

        slope_per_hour, _intercept = np.polyfit(times_hours, values, 1)
        if slope_per_hour > 0.02:
            hours_to_crit = (crit_pct - current_disk) / slope_per_hour
            if 0 < hours_to_crit <= 72.0:
                findings.append(
                    self._finding(
                        hostname=server.hostname,
                        metric_or_source="disk.forecast.linear",
                        current_value=f"[ESTIMATE] {current_disk:.1f}% (+{slope_per_hour:.3f}%/h; ~{hours_to_crit:.1f}h to {crit_pct:.0f}%)",
                        expected_baseline=f"Stable disk usage (< {crit_pct:.0f}%)",
                        detection_method="predictive_forecast",
                        severity="High" if hours_to_crit <= 24.0 else "Medium",
                        ts=ts,
                        is_forecast=True,
                        evidence=(
                            f"[ESTIMATE] Linear disk trend predicts {server.hostname} disk ({current_disk:.1f}%) "
                            f"may reach {crit_pct:.0f}% in approximately {hours_to_crit:.1f} hours "
                            f"(growth rate {slope_per_hour:.3f}%/hr)."
                        ),
                        recommended_action="Review fast-growing directories and schedule cleanup or capacity growth.",
                    )
                )

        return findings

    def _log_analysis_checks(
        self,
        server: Server,
        logs_24h: list[SystemLog],
        logs_prev_week: list[SystemLog],
        ts: datetime,
    ) -> list[AnomalyFindingSchema]:
        findings: list[AnomalyFindingSchema] = []
        if not logs_24h:
            return findings

        # Aggregate counts by fingerprint
        curr_by_fp: dict[str, dict[str, Any]] = {}
        for entry in logs_24h:
            if entry.severity not in ("CRITICAL", "ERROR"):
                continue
            bucket = curr_by_fp.setdefault(
                entry.fingerprint,
                {"count": 0, "sample": entry},
            )
            bucket["count"] += entry.occurrence_count

        prev_by_fp: dict[str, int] = {}
        for entry in logs_prev_week:
            if entry.severity not in ("CRITICAL", "ERROR"):
                continue
            prev_by_fp[entry.fingerprint] = prev_by_fp.get(entry.fingerprint, 0) + entry.occurrence_count

        for fp, info in curr_by_fp.items():
            count_24h = int(info["count"])
            sample: SystemLog = info["sample"]
            prev_count = prev_by_fp.get(fp, 0)

            # Recurring error in 24h
            if count_24h >= 5:
                findings.append(
                    self._finding(
                        hostname=server.hostname,
                        metric_or_source=f"logs.{sample.log_source}",
                        current_value=f"{count_24h} occurrences in 24h",
                        expected_baseline=f"Previous week baseline: {prev_count} occurrences",
                        detection_method="log_analysis",
                        severity="High" if sample.severity == "CRITICAL" or count_24h >= 10 else "Medium",
                        ts=ts,
                        evidence=(
                            f"Recurring {sample.severity} log pattern on {server.hostname} "
                            f"({sample.source_collector}/{sample.log_source}): '{sample.message[:140]}' "
                            f"appeared {count_24h} times in 24h."
                        ),
                        recommended_action="Inspect full stack trace / Event Viewer details and correlate with service health.",
                    )
                )

            # Newly appearing error pattern compared to prior week
            if prev_count == 0 and (sample.severity == "CRITICAL" or count_24h >= 3):
                findings.append(
                    self._finding(
                        hostname=server.hostname,
                        metric_or_source=f"logs.new_pattern[{sample.log_source}]",
                        current_value=f"New error pattern ({count_24h}x in 24h)",
                        expected_baseline="0 occurrences in previous 7 days",
                        detection_method="log_analysis",
                        severity="High" if sample.severity == "CRITICAL" else "Medium",
                        ts=ts,
                        evidence=(
                            f"Newly appearing {sample.severity} pattern in {sample.log_source}: "
                            f"'{sample.message[:140]}' (not present in previous week's logs)."
                        ),
                        recommended_action="Review recent configuration or application changes matching the new error signature.",
                    )
                )

            # Week-over-week frequency spike
            if prev_count > 0 and (count_24h / prev_count) >= self.settings.log_spike_ratio_threshold and count_24h >= 4:
                ratio = count_24h / prev_count
                findings.append(
                    self._finding(
                        hostname=server.hostname,
                        metric_or_source=f"logs.spike[{sample.log_source}]",
                        current_value=f"{count_24h} errors ({ratio:.1f}x vs prior week)",
                        expected_baseline=f"{prev_count} errors in prior week",
                        detection_method="log_analysis",
                        severity="High" if ratio >= 4.0 else "Medium",
                        ts=ts,
                        evidence=(
                            f"Error frequency spike ({ratio:.1f}x) for {sample.log_source} on {server.hostname}: "
                            f"'{sample.message[:120]}'."
                        ),
                        recommended_action="Triage escalating error trend before it triggers service outage.",
                    )
                )

        return findings

    def _finding(
        self,
        *,
        hostname: str,
        metric_or_source: str,
        current_value: str,
        expected_baseline: str,
        detection_method: str,
        severity: SeverityLevel,
        ts: datetime,
        evidence: str,
        recommended_action: str,
        is_forecast: bool = False,
    ) -> AnomalyFindingSchema:
        return AnomalyFindingSchema(
            hostname=hostname,
            metric_or_source=metric_or_source,
            current_value=current_value,
            expected_baseline=expected_baseline,
            detection_method=detection_method,
            severity=severity,
            timestamp=ts,
            evidence=evidence,
            recommended_action=recommended_action,
            is_forecast=is_forecast,
            fingerprint=_make_fingerprint(hostname, detection_method, metric_or_source),
        )
