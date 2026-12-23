# Runbook: Disk I/O Bottlenecks

**Category:** storage_io
**Applies To:** Linux, Windows

## Symptoms
- Combined disk read/write IOPS exceeds expected baseline or warning threshold (>2000 IOPS).
- High I/O wait (`%iowait` on Linux) or Event ID 153 / 833 I/O latency warnings on Windows.

## Diagnostic Checks (Read-Only)
- **Linux:** Run `iostat -xz 1 3` and `iotop -o -b -n 3`.
- **Windows:** Inspect `PhysicalDisk` Avg. Disk sec/Read and Avg. Disk sec/Write counters and Storage/System event logs.
- Check for concurrent backup snapshots, antivirus full scans, or unindexed table scans.

## Preventive Actions (Requires Human Approval)
1. Reschedule heavy backups, antivirus scans, and ETL batch jobs to off-peak hours.
2. Separate database data, transaction logs, and OS volumes onto dedicated high-IOPS storage tiers.
3. Optimize expensive database queries and enable proper caching/indexing.
4. Engage storage/hypervisor team if underlying SAN/disk latency exceeds 20ms.
