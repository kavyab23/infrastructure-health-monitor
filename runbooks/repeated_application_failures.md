# Runbook: Repeated Application Failures

**Category:** application_logs
**Applies To:** Linux, Windows

## Symptoms
- Same error fingerprint recurs >= 5 times in 24 hours, or error frequency spikes >= 2x compared to prior week.
- Newly appearing Critical or Error patterns following a release or dependency change.

## Diagnostic Checks (Read-Only)
- Inspect full stack traces and correlation IDs in Graylog for the flagged error fingerprint.
- Check database connection pool saturation, upstream API timeouts, and TLS certificate expiration.
- Compare recent code/configuration deployments against the onset timestamp of the new pattern.

## Preventive Actions (Requires Human Approval)
1. Tune connection pool sizes, circuit breakers, and retry budgets for downstream dependencies.
2. Roll back or hotfix faulty application releases after engineering sign-off.
3. Add synthetic health checks and early-warning alerts for recurring error signatures.
