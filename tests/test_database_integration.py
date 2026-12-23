"""Database integration tests verifying deduplication, schemas, and relationships."""

from __future__ import annotations

from datetime import date, datetime, timezone

from backend.app.database.repository import MonitoringRepository


def test_database_deduplication_and_relationships(db_repo: MonitoringRepository):
    now = datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc)
    server = db_repo.upsert_server(
        hostname="linux-db-test",
        os_type="linux",
        os_version="RHEL 9",
        ip_address="10.1.1.5",
        last_seen_at=now,
    )

    snap_payload = {
        "collected_at": now,
        "cpu_usage_pct": 85.0,
        "memory_usage_pct": 70.0,
        "disk_usage_pct": 88.0,
        "filesystem_usage": {"/": 88.0},
        "is_available": True,
    }
    s1 = db_repo.save_metric_snapshot(server, snap_payload)
    s2 = db_repo.save_metric_snapshot(server, snap_payload)
    assert s1.id == s2.id  # duplicate prevented

    hr = db_repo.upsert_health_record(
        server,
        {
            "record_date": date(2026, 12, 10),
            "overall_status": "critical",
            "risk_score": 85.0,
            "anomaly_count": 1,
            "summary": "Disk > 85%",
        },
    )
    hr_updated = db_repo.upsert_health_record(
        server,
        {
            "record_date": date(2026, 12, 10),
            "overall_status": "at_risk",
            "risk_score": 55.0,
            "anomaly_count": 1,
            "summary": "Updated record",
        },
    )
    assert hr.id == hr_updated.id
    assert hr_updated.overall_status == "at_risk"

    finding = db_repo.save_anomaly_finding(
        server,
        {
            "metric_or_source": "disk.usage[/]",
            "current_value": "88.0%",
            "expected_baseline": "< 85.0%",
            "detection_method": "rule_based",
            "severity": "Critical",
            "evidence": "Root disk at 88%",
            "recommended_action": "Rotate logs",
            "fingerprint": "fp-disk-root",
            "detected_at": now,
        },
        health_record=hr_updated,
    )
    rec = db_repo.save_ai_recommendation(
        server,
        {
            "risk_rank": "Critical",
            "explanation": "Disk above threshold.",
            "preventive_actions": ["Rotate /var/log"],
            "runbook_citations": ["disk_space_exhaustion.md"],
            "has_matching_runbook": True,
            "executive_summary": "Action needed.",
            "model_used": "llama3.2",
        },
        finding=finding,
    )
    db_repo.session.commit()

    assert rec.approval_status == "pending_human_approval"
    approved = db_repo.approve_recommendation(rec.id, "approved", "sre-admin")
    assert approved is not None
    assert approved.approval_status == "approved"
    assert approved.approved_by == "sre-admin"
