# Runbook: High CPU Utilization

**Category:** compute
**Applies To:** Linux, Windows

## Symptoms
- CPU utilization exceeds warning (75%) or critical (90%) thresholds.
- Load average (Linux) or Processor Queue Length (Windows) spikes above normal baseline.

## Diagnostic Checks (Read-Only)
- **Linux:** Run `top -b -n 1 | head -n 20` or `ps -eo pid,ppid,cmd,%cpu,%mem --sort=-%cpu | head -n 15`.
- **Windows:** Run `Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 Name,Id,CPU,WS`.
- Correlate spike start time with scheduled cron jobs, Windows Task Scheduler tasks, or recent deployments.

## Preventive Actions (Requires Human Approval)
1. Throttle or reschedule batch jobs and backups outside peak traffic windows.
2. Adjust worker thread pool limits or application concurrency settings.
3. Scale horizontally or add vCPU capacity if sustained baseline utilization exceeds 75%.
4. Investigate runaway queries or missing database indexes if database processes dominate CPU.
