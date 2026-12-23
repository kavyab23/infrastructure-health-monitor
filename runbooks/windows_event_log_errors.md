# Runbook: Windows Event Log Errors

**Category:** windows_logs
**Applies To:** Windows

## Symptoms
- Elevated Windows Event Log Error or Critical events shipped via Winlogbeat to Graylog.
- Event IDs such as 153 (disk I/O retry), 833 (SQL I/O latency), 5002 (IIS AppPool failure), 7034 (service crash), or 4625 (auth failures).

## Diagnostic Checks (Read-Only)
- Query `Get-WinEvent` for the specific Event ID, ProviderName, and correlated timestamps.
- Cross-reference disk, memory, and service telemetry in Zabbix for the same hostname.
- Distinguish newly appearing Event IDs from baseline noisy events.

## Preventive Actions (Requires Human Approval)
1. Address underlying hardware, storage driver, or IIS application pool stability issues cited by the Event ID.
2. Apply vendor-recommended Windows Server cumulative patches during scheduled maintenance windows.
3. Tune Winlogbeat channel filters to ensure System, Application, and Security critical events are never dropped.
