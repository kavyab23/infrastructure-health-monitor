# Runbook: Failed Windows Services

**Category:** windows_services
**Applies To:** Windows

## Symptoms
- Critical Windows service (e.g., `W3SVC`, `MSSQLSERVER`, `Zabbix Agent 2`, `graylog-sidecar`, `winlogbeat`) transitions to Stopped state.
- Service Control Manager Event ID 7031 or 7034 logged in System Event Log.

## Diagnostic Checks (Read-Only)
- Inspect `Get-Service <ServiceName>` and `Get-WinEvent -LogName System -MaxEvents 50` filtered for Event IDs `7031`, `7034`, `7000`.
- Verify service logon account password expiration or permission changes.
- Check dependent services and port conflicts (`netstat -ano`).

## Preventive Actions (Requires Human Approval)
1. Transition service logon accounts to Group Managed Service Accounts (gMSA) to prevent password expiration outages.
2. Configure Service Recovery options cautiously after confirming no persistent crash loop exists.
3. Audit Windows Update reboots and service dependency startup ordering.
4. Keep human approval before restarting stateful services (databases, IIS app pools).
