# Runbook: Disk Space Exhaustion

**Category:** storage
**Applies To:** Linux, Windows

## Symptoms
- Filesystem usage exceeds 85% or predictive forecast estimates exhaustion within 72 hours.
- Database write failures or log ingestion stalls due to low free space.

## Diagnostic Checks (Read-Only)
- **Linux:** Run `df -h` and `du -xh --max-depth=2 /var | sort -rh | head -n 15`.
- **Windows:** Check volume usage via `Get-PSDrive -PSProvider FileSystem` and inspect large log/temp folders.
- Verify whether deleted-but-open files hold space (`lsof +L1` on Linux).

## Preventive Actions (Requires Human Approval)
1. Enforce `logrotate` policies with compression and retention limits on `/var/log` and application log folders.
2. Archive and purge stale temporary files, crash dumps, and old package caches after engineer verification.
3. Expand LVM/cloud block volumes and resize filesystems before usage crosses 90%.
4. Configure Zabbix `timeleft` alerts for early capacity planning.
