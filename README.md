# AI-Powered Infrastructure Health Monitoring and Automated Reporting System

End-to-end infrastructure health monitoring platform for **Linux** and **Windows** servers combining deterministic anomaly detection, **Zabbix** & **Graylog** telemetry, **ChromaDB** runbook retrieval, **LangGraph + Ollama** local AI analysis, **PostgreSQL**, **Grafana**, **APScheduler**, **Jinja2** HTML daily reports, and **Ansible** agent provisioning.

## Architecture Overview

1. **Agents & Collectors (Ansible-managed)**:
   - **Zabbix Agent 2** collects CPU, memory, disk, filesystem, disk IOPS, network traffic/errors, running/failed services, uptime, availability, and load/queue performance.
   - **Graylog Sidecar + Filebeat (Linux) / Winlogbeat (Windows)** ships syslog and Windows Event Logs centrally to Graylog.
2. **Collection & Normalization (`backend/app/integrations`, `backend/app/collectors`)**:
   - Connects securely to Zabbix JSON-RPC and Graylog REST APIs (or runs in `DATA_SOURCE_MODE=simulated` for local demos).
   - Normalizes Linux and Windows metric keys and log formats into one unified schema per hostname.
   - Detects stale/unresponsive hosts and computes 24h aggregates using Pandas & NumPy.
3. **Deterministic Anomaly Detection (`backend/app/detection`)**:
   - **Rule-based**: CPU/memory/disk (>85%) thresholds, stopped critical services, high disk IOPS, network errors, stale hosts.
   - **Historical Baseline**: Z-score deviation against 7-day history for sudden CPU/memory/disk spikes.
   - **Predictive Forecast**: Zabbix `forecast`/`timeleft` items + NumPy linear trend estimates clearly labeled `[ESTIMATE]`.
   - **Log Analysis**: Recurring errors, newly appearing error patterns, and week-over-week frequency spikes.
4. **Grounded AI Workflow (`backend/app/ai`)**:
   - **ChromaDB** indexes markdown runbooks (`runbooks/*.md`).
   - **LangGraph** orchestrates 6 nodes using local **Ollama** (`receive_findings` -> `retrieve_runbooks` -> `analyze_evidence` -> `rank_risks` -> `generate_actions` -> `generate_summary`).
   - Strict grounding validator ensures the LLM never invents metrics/hosts, cites retrieved runbooks (or explicitly states when none match), and never auto-executes remediation commands (`pending_human_approval`).
5. **Storage, Dashboards, Scheduling & API (`backend/app/database`, `grafana`, `backend/app/scheduler`, `backend/app/reports`, `backend/app/api`)**:
   - **PostgreSQL** stores 8 normalized tables (`servers`, `metric_snapshots`, `system_logs`, `health_records`, `anomaly_findings`, `ai_recommendations`, `daily_reports`, `runbook_metadata`).
   - **Grafana** dashboard connects directly to PostgreSQL with hostname, OS, severity, and time filters.
   - **APScheduler** runs nightly collection/analysis (`0 2 * * *`) and morning HTML report generation + SMTP delivery (`0 7 * * *`).
   - **FastAPI** exposes authenticated RBAC endpoints (`viewer`, `operator`, `admin`).

## Quick Start (Local Simulated Prototype)

```powershell
cd infrastructure-health-monitor
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
```

Set `DATA_SOURCE_MODE=simulated` and `DATABASE_URL=sqlite:///./data/demo_infra_health.db` (or point to PostgreSQL) in `.env`, then run the demo:

```powershell
python -m scripts.run_demo
uvicorn backend.app.main:app --reload
```

Open Swagger API docs at `http://localhost:8000/docs`. Use header `X-API-Key: change-me-admin-key-dev-only` (or the value from `.env`).

## Docker Compose Deployment (PostgreSQL + Grafana + Ollama + Backend)

```bash
cp .env.example .env
docker compose up -d --build
# Pull local LLM model inside Ollama container:
docker exec -it infra_ollama ollama pull llama3.2
```

- FastAPI Backend: `http://localhost:8000/docs`
- Grafana Dashboard: `http://localhost:3000` (default `admin` / `admin`, dashboard: **AI Infrastructure Health Monitor**)
- Optional live Zabbix + Graylog profile:

```bash
docker compose --profile live-monitoring up -d
```

## Email & Report Configuration

Configure SMTP environment variables in `.env`:
- `EMAIL_ENABLED=true`
- `SMTP_HOST`, `SMTP_PORT=587`, `SMTP_USE_TLS=true`
- `SMTP_USERNAME`, `SMTP_PASSWORD`
- `EMAIL_FROM`, `EMAIL_RECIPIENTS=ops-team@example.com,sre-lead@example.com`

## Ansible Agent Deployment

```bash
export GRAYLOG_SIDECAR_TOKEN="<your-token>"
ansible-playbook -i ansible/inventory/hosts.ini ansible/playbooks/deploy_agents.yml
```

## Running Tests

```powershell
pytest -v
```
