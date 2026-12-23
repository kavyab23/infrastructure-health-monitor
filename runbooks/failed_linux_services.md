# Runbook: Failed Linux Services

**Category:** linux_services
**Applies To:** Linux

## Symptoms
- Critical systemd unit (e.g., `nginx`, `postgresql`, `pgbouncer`, `zabbix-agent2`, `filebeat`) enters `failed` or `inactive` state.
- Systemd exit failure logs appear in Graylog via Filebeat.

## Diagnostic Checks (Read-Only)
- Run `systemctl status <service-name> --no-pager` and `journalctl -u <service-name> -n 100 --no-pager`.
- Validate configuration syntax before considering a restart (e.g., `nginx -t`, `sshd -t`).
- Check resource exhaustion (`OOM`, open file limits `ulimit -n`, or full disk).

## Preventive Actions (Requires Human Approval)
1. Fix invalid configuration files or missing TLS/credential paths identified in journald before restarting.
2. Configure systemd `Restart=on-failure` and `RestartSec=5s` only after verifying root cause.
3. Add pre-reload configuration validation hooks to Ansible deployment playbooks.
4. Ensure systemd service dependencies (`After=network-online.target`) are properly declared.
