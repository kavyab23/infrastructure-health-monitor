"""Tests for ChromaDB runbook retrieval, LangGraph workflow, and AI grounding validation."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import httpx
import respx

from backend.app.ai.runbook_store import RunbookKnowledgeBase
from backend.app.ai.workflow import AIAnalysisWorkflow, validate_grounded_ai_output
from backend.app.core.config import Settings
from backend.app.database.repository import MonitoringRepository
from backend.app.schemas.api_schemas import AnomalyFindingSchema


def test_chromadb_sync_and_retrieval(test_settings: Settings, db_repo: MonitoringRepository):
    kb = RunbookKnowledgeBase(test_settings)
    synced = kb.sync_directory(repo=db_repo)
    assert synced == 9
    assert kb.count_chunks() >= 9

    matches = kb.retrieve("linux disk space exhaustion 92 percent filesystem full", top_k=2)
    assert len(matches) >= 1
    assert any(m["filename"] == "disk_space_exhaustion.md" for m in matches)


@respx.mock
def test_langgraph_workflow_with_mocked_ollama(test_settings: Settings, db_repo: MonitoringRepository):
    kb = RunbookKnowledgeBase(test_settings)
    kb.sync_directory(repo=db_repo)

    mocked_llm_payload = {
        "evidence_analysis": "CPU reached 95% on linux-db-01.",
        "risk_rank": "Critical",
        "explanation": "Sustained CPU saturation on linux-db-01 exceeds 90% threshold.",
        "preventive_actions": [
            "Throttle batch jobs outside peak traffic windows.",
            "Inspect top CPU-consuming processes before taking action.",
        ],
        "executive_summary": "linux-db-01 requires engineer review due to Critical CPU load.",
    }
    respx.post(f"{test_settings.ollama_base_url}/api/chat").mock(
        return_value=httpx.Response(
            200,
            json={"message": {"content": json.dumps(mocked_llm_payload)}},
        )
    )

    workflow = AIAnalysisWorkflow(test_settings, kb)
    finding = AnomalyFindingSchema(
        hostname="linux-db-01",
        metric_or_source="cpu.utilization",
        current_value="95.0%",
        expected_baseline="< 75.0%",
        detection_method="rule_based",
        severity="Critical",
        timestamp=datetime(2026, 12, 10, 11, 0, tzinfo=timezone.utc),
        evidence="CPU utilization reached 95.0%.",
        recommended_action="Check top processes.",
    )
    result = workflow.run(hostname="linux-db-01", os_type="linux", findings=[finding])

    assert result["risk_rank"] == "Critical"
    assert result["has_matching_runbook"] is True
    assert len(result["runbook_citations"]) >= 1
    assert result["model_used"] == test_settings.ollama_model


def test_ai_output_validation_blocks_hallucinations_and_missing_runbooks():
    findings = [{"hostname": "linux-web-01", "severity": "High"}]
    bad_output = {
        "risk_rank": "UNKNOWN",
        "explanation": "Check win-sql-99 as well because it also failed.",
        "preventive_actions": ["Run rm -rf /tmp"],
        "runbook_citations": ["nonexistent.md"],
        "executive_summary": "win-sql-99 and linux-web-01 failed.",
    }
    cleaned, warnings = validate_grounded_ai_output(
        output=bad_output,
        findings=findings,
        retrieved_runbooks=[],
    )

    assert cleaned["risk_rank"] == "High"
    assert cleaned["has_matching_runbook"] is False
    assert cleaned["runbook_citations"] == []
    assert "no matching runbook" in cleaned["explanation"].lower()
    assert "win-sql-99" not in cleaned["explanation"]
    assert len(warnings) >= 1
