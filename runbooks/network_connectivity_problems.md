# Runbook: Network Connectivity Problems

**Category:** network
**Applies To:** Linux, Windows

## Symptoms
- Network error/drop rate exceeds threshold (> 0.02) or host stops reporting telemetry (`stale_host`).
- Intermittent timeouts to Zabbix Server, Graylog, or upstream dependencies.

## Diagnostic Checks (Read-Only)
- **Linux:** Inspect `ip -s link`, `ss -s`, and `ethtool <iface>` for RX/TX drops, CRC errors, or link flaps.
- **Windows:** Inspect `Get-NetAdapterStatistics` and `Test-NetConnection` to monitoring endpoints.
- Verify DNS resolution, firewall rules (ports 10050/10051 for Zabbix, 5044/9000 for Graylog), and switch port counters.

## Preventive Actions (Requires Human Approval)
1. Replace faulty patch cables/SFPs or correct duplex/MTU mismatches with the network team.
2. Review host firewall/NSG rules to ensure monitoring ports remain consistently permitted.
3. Configure redundant NIC teaming/bonding for critical production servers.
4. Enable TCP keepalive and retry backoff in monitoring agents.
