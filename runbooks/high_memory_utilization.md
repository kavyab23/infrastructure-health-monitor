# Runbook: High Memory Utilization

**Category:** memory
**Applies To:** Linux, Windows

## Symptoms
- Memory utilization exceeds warning (80%) or critical (92%) thresholds.
- Swap/pagefile activity rises sharply or OOM killer events appear in logs.

## Diagnostic Checks (Read-Only)
- **Linux:** Inspect `free -h`, `ps -eo pid,cmd,%mem,rss --sort=-%mem | head -n 15`, and `dmesg -T | grep -i oom`.
- **Windows:** Inspect `Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 10 Name,Id,WorkingSet64`.
- Compare working set growth over the past 24 hours to identify memory leaks.

## Preventive Actions (Requires Human Approval)
1. Configure explicit memory limits (`MemoryMax` in systemd, `max server memory` in SQL Server, or JVM `-Xmx`).
2. Schedule controlled rolling restarts during maintenance windows for processes exhibiting steady heap leaks.
3. Increase physical RAM or pagefile/swap headroom if workload growth is legitimate.
