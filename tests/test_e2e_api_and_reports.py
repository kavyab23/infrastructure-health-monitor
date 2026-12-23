"""End-to-end tests for full simulated pipeline, Jinja2 HTML reports, SMTP email, and FastAPI RBAC endpoints."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from backend.app.core.config import Settings
from backend.app.main import create_app


def test_end_to_end_pipeline_api_and_reports(test_settings: Settings, monkeypatch):
    # Disable Ollama HTTP call in this E2E test to verify deterministic fallback + full pipeline
    monkeypatch.setattr(test_settings, "ai_enabled", False)

    app = create_app()
    with TestClient(app) as client:
        # 1. Unauthenticated /health works, protected /api/* requires credentials
        assert client.get("/health").status_code == 200
        assert client.get("/api/servers").status_code == 401

        viewer_headers = {"X-API-Key": "test-viewer-key"}
        operator_headers = {"X-API-Key": "test-operator-key"}
        admin_headers = {"X-API-Key": "test-admin-key"}

        # Viewer cannot trigger pipeline or upload runbooks (RBAC 403)
        assert client.post("/api/pipeline/run", headers=viewer_headers).status_code == 403
        assert (
            client.post(
                "/api/runbooks/upload",
                headers=operator_headers,
                files={"file": ("custom.md", b"# Custom\nContent", "text/markdown")},
            ).status_code
            == 403
        )

        # 2. Trigger end-to-end simulated pipeline + report generation as operator
        gen_resp = client.post(
            "/api/reports/generate",
            headers=operator_headers,
            json={"run_pipeline_first": True, "send_email": False},
        )
        assert gen_resp.status_code == 200
        report_data = gen_resp.json()
        assert report_data["total_servers"] == 6
        assert report_data["critical_servers"] >= 1
        assert report_data["offline_servers"] >= 1
        html_path = Path(report_data["html_path"])
        assert html_path.exists()
        html_text = html_path.read_text(encoding="utf-8")
        assert "Daily Infrastructure Health Report" in html_text
        assert "linux-db-01" in html_text
        assert "win-sql-01" in html_text

        # 3. Verify all FastAPI read endpoints
        servers_resp = client.get("/api/servers", headers=viewer_headers)
        assert servers_resp.status_code == 200
        assert len(servers_resp.json()) == 6

        detail_resp = client.get("/api/servers/win-app-01", headers=viewer_headers)
        assert detail_resp.status_code == 200
        assert detail_resp.json()["os_type"] == "windows"
        assert detail_resp.json()["latest_metrics"] is not None

        summary_resp = client.get("/api/health/summary", headers=viewer_headers)
        assert summary_resp.status_code == 200
        assert summary_resp.json()["total_servers"] == 6

        host_health = client.get("/api/health/linux-db-01", headers=viewer_headers)
        assert host_health.status_code == 200
        assert host_health.json()["overall_status"] == "critical"

        anomalies_resp = client.get("/api/anomalies", headers=viewer_headers)
        assert anomalies_resp.status_code == 200
        assert len(anomalies_resp.json()) >= 5

        recs_resp = client.get("/api/recommendations", headers=viewer_headers)
        assert recs_resp.status_code == 200
        recs = recs_resp.json()
        assert len(recs) >= 3
        assert all(r["approval_status"] == "pending_human_approval" for r in recs)

        # Human approval workflow
        approve_resp = client.post(
            f"/api/recommendations/{recs[0]['id']}/approve",
            headers=operator_headers,
            json={"decision": "approved"},
        )
        assert approve_resp.status_code == 200
        assert approve_resp.json()["approval_status"] == "approved"

        reports_resp = client.get("/api/reports", headers=viewer_headers)
        assert reports_resp.status_code == 200
        assert len(reports_resp.json()) >= 1

        # 4. Admin uploads a new runbook
        upload_resp = client.post(
            "/api/runbooks/upload",
            headers=admin_headers,
            files={
                "file": (
                    "custom_redis_runbook.md",
                    b"# Runbook: Redis Memory Eviction\n\n**Category:** cache\n\n1. Inspect maxmemory policy.",
                    "text/markdown",
                )
            },
        )
        assert upload_resp.status_code == 200
        assert upload_resp.json()["doc_id"] == "custom_redis_runbook"

        # 5. System status endpoint
        status_resp = client.get("/api/system/status", headers=viewer_headers)
        assert status_resp.status_code == 200
        status_json = status_resp.json()
        assert status_json["database_connected"] is True
        assert status_json["chromadb_ready"] is True
        assert status_json["runbook_count"] >= 9


def test_report_email_delivery_mocked_smtp(test_settings: Settings, monkeypatch):
    monkeypatch.setattr(test_settings, "ai_enabled", False)
    monkeypatch.setattr(test_settings, "email_enabled", True)
    monkeypatch.setattr(test_settings, "email_recipients", "sre@example.com")
    monkeypatch.setattr(test_settings, "smtp_host", "smtp.test.local")
    monkeypatch.setattr(test_settings, "smtp_use_tls", False)

    mock_smtp_instance = MagicMock()
    mock_smtp_cls = MagicMock()
    mock_smtp_cls.return_value.__enter__.return_value = mock_smtp_instance
    monkeypatch.setattr("backend.app.reports.generator.smtplib.SMTP", mock_smtp_cls)

    app = create_app()
    with TestClient(app) as client:
        resp = client.post(
            "/api/reports/generate",
            headers={"X-API-Key": "test-operator-key"},
            json={"run_pipeline_first": True, "send_email": True},
        )
        assert resp.status_code == 200
        assert resp.json()["email_sent"] is True
        mock_smtp_instance.send_message.assert_called_once()
