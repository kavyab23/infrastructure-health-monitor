"""LangGraph + Ollama workflow for grounded infrastructure anomaly analysis."""

from __future__ import annotations

import json
import re
from typing import Any, TypedDict

import httpx
from langgraph.graph import END, START, StateGraph

from backend.app.ai.runbook_store import RunbookKnowledgeBase
from backend.app.core.config import Settings
from backend.app.core.logging import get_logger
from backend.app.schemas.api_schemas import AnomalyFindingSchema

logger = get_logger(__name__)

SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


class AnalysisState(TypedDict, total=False):
    hostname: str
    os_type: str
    findings: list[dict[str, Any]]
    retrieved_runbooks: list[dict[str, Any]]
    has_matching_runbook: bool
    evidence_analysis: str
    risk_rank: str
    explanation: str
    preventive_actions: list[str]
    runbook_citations: list[str]
    executive_summary: str
    model_used: str
    validation_warnings: list[str]


class OllamaClient:
    """Thin, timeout-protected HTTP client for local Ollama inference."""

    def __init__(self, settings: Settings, http_client: httpx.Client | None = None) -> None:
        self.settings = settings
        self.base_url = settings.ollama_base_url.rstrip("/")
        self.model = settings.ollama_model
        self.client = http_client or httpx.Client(timeout=settings.ollama_timeout_seconds)

    def health_check(self) -> bool:
        try:
            resp = self.client.get(f"{self.base_url}/api/tags", timeout=2.0)
            return resp.status_code == 200
        except Exception:
            return False

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        """Call Ollama /api/chat requesting JSON output."""
        payload = {
            "model": self.model,
            "stream": False,
            "format": "json",
            "options": {"temperature": self.settings.ollama_temperature},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        resp = self.client.post(f"{self.base_url}/api/chat", json=payload)
        resp.raise_for_status()
        data = resp.json()
        raw_content = data.get("message", {}).get("content", "{}")
        return dict(json.loads(raw_content))


def validate_grounded_ai_output(
    *,
    output: dict[str, Any],
    findings: list[dict[str, Any]],
    retrieved_runbooks: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[str]]:
    """Verify AI output does not fabricate unsupported claims or skip runbook grounding."""
    warnings: list[str] = []
    cleaned = dict(output)

    # Validate risk rank
    allowed_ranks = {"Critical", "High", "Medium", "Low"}
    if cleaned.get("risk_rank") not in allowed_ranks:
        highest = max(
            (f.get("severity", "Low") for f in findings),
            key=lambda s: SEVERITY_ORDER.get(s, 1),
            default="Low",
        )
        cleaned["risk_rank"] = highest
        warnings.append("risk_rank normalized to deterministic highest severity.")

    # Enforce runbook grounding rule
    has_runbook = len(retrieved_runbooks) > 0
    cleaned["has_matching_runbook"] = has_runbook
    if not has_runbook:
        cleaned["runbook_citations"] = []
        cleaned["preventive_actions"] = [
            "No matching runbook exists in the knowledge base. Escalate to an on-call infrastructure engineer for manual triage before taking any action."
        ]
        explanation = str(cleaned.get("explanation") or "").strip()
        if "no matching runbook" not in explanation.lower():
            cleaned["explanation"] = (
                f"{explanation} Note: No matching runbook exists in the knowledge base."
            ).strip()
    else:
        valid_files = {r["filename"] for r in retrieved_runbooks if r.get("filename")}
        cited = [c for c in (cleaned.get("runbook_citations") or []) if c in valid_files]
        if not cited:
            cited = sorted(valid_files)
        cleaned["runbook_citations"] = cited

    # Guard against mentioning other hostnames not in findings
    allowed_hosts = {str(f.get("hostname", "")).lower() for f in findings}
    text_blob = f"{cleaned.get('explanation', '')} {cleaned.get('executive_summary', '')}"
    mentioned_hosts = set(re.findall(r"\b(?:linux|win)-[a-z0-9-]+\b", text_blob.lower()))
    unexpected = mentioned_hosts - allowed_hosts
    if unexpected:
        warnings.append(f"Removed ungrounded host references: {sorted(unexpected)}")
        for bad_host in unexpected:
            for field in ("explanation", "executive_summary"):
                cleaned[field] = re.sub(
                    re.escape(bad_host), "[REDACTED_UNVERIFIED_HOST]", str(cleaned.get(field, "")), flags=re.I
                )

    return cleaned, warnings


class AIAnalysisWorkflow:
    """LangGraph workflow orchestrating grounded anomaly analysis using Ollama & ChromaDB."""

    def __init__(
        self,
        settings: Settings,
        runbook_store: RunbookKnowledgeBase,
        ollama_client: OllamaClient | None = None,
    ) -> None:
        self.settings = settings
        self.runbook_store = runbook_store
        self.ollama = ollama_client or OllamaClient(settings)
        self.graph = self._build_graph()

    def _build_graph(self):
        builder = StateGraph(AnalysisState)
        builder.add_node("receive_findings", self._node_receive_findings)
        builder.add_node("retrieve_runbooks", self._node_retrieve_runbooks)
        builder.add_node("analyze_evidence", self._node_analyze_evidence)
        builder.add_node("rank_risks", self._node_rank_risks)
        builder.add_node("generate_actions", self._node_generate_explanation_and_actions)
        builder.add_node("generate_summary", self._node_generate_executive_summary)

        builder.add_edge(START, "receive_findings")
        builder.add_edge("receive_findings", "retrieve_runbooks")
        builder.add_edge("retrieve_runbooks", "analyze_evidence")
        builder.add_edge("analyze_evidence", "rank_risks")
        builder.add_edge("rank_risks", "generate_actions")
        builder.add_edge("generate_actions", "generate_summary")
        builder.add_edge("generate_summary", END)
        return builder.compile()

    def run(
        self,
        *,
        hostname: str,
        os_type: str,
        findings: list[AnomalyFindingSchema],
    ) -> dict[str, Any]:
        """Execute the full LangGraph workflow for one server's findings."""
        if not findings:
            return {
                "hostname": hostname,
                "risk_rank": "Low",
                "explanation": f"No anomalies were detected on {hostname} ({os_type}).",
                "preventive_actions": [],
                "runbook_citations": [],
                "has_matching_runbook": False,
                "executive_summary": f"{hostname} is operating within normal baselines.",
                "model_used": "deterministic-none",
                "validation_warnings": [],
            }

        initial_state: AnalysisState = {
            "hostname": hostname,
            "os_type": os_type,
            "findings": [f.model_dump(mode="json") for f in findings],
        }
        final_state = self.graph.invoke(initial_state)

        validated, warnings = validate_grounded_ai_output(
            output={
                "risk_rank": final_state.get("risk_rank", "Medium"),
                "explanation": final_state.get("explanation", ""),
                "preventive_actions": final_state.get("preventive_actions", []),
                "runbook_citations": final_state.get("runbook_citations", []),
                "has_matching_runbook": final_state.get("has_matching_runbook", False),
                "executive_summary": final_state.get("executive_summary", ""),
            },
            findings=initial_state["findings"],
            retrieved_runbooks=final_state.get("retrieved_runbooks", []),
        )
        validated["hostname"] = hostname
        validated["model_used"] = final_state.get("model_used", self.settings.ollama_model)
        validated["validation_warnings"] = warnings
        return validated

    def _node_receive_findings(self, state: AnalysisState) -> AnalysisState:
        findings = state.get("findings", [])
        logger.info(
            "langgraph_receive_findings",
            hostname=state.get("hostname"),
            finding_count=len(findings),
        )
        return {"findings": findings}

    def _node_retrieve_runbooks(self, state: AnalysisState) -> AnalysisState:
        findings = state.get("findings", [])
        os_type = state.get("os_type", "linux")
        query_parts = [
            f"{os_type} {f.get('metric_or_source', '')} {f.get('detection_method', '')} {f.get('evidence', '')}"
            for f in findings
        ]
        query = " ".join(query_parts)
        matches = self.runbook_store.retrieve(query, top_k=3)
        return {
            "retrieved_runbooks": matches,
            "has_matching_runbook": len(matches) > 0,
            "runbook_citations": sorted({m["filename"] for m in matches if m.get("filename")}),
        }

    def _node_analyze_evidence(self, state: AnalysisState) -> AnalysisState:
        findings = state.get("findings", [])
        runbooks = state.get("retrieved_runbooks", [])
        hostname = state.get("hostname", "unknown")

        if self.settings.ai_enabled:
            try:
                system_prompt = (
                    "You are a senior SRE analyst. Analyze ONLY the provided deterministic monitoring "
                    "findings and retrieved runbooks. NEVER invent metrics, timestamps, or hostnames. "
                    "Return JSON with keys: evidence_analysis (string), risk_rank (Critical|High|Medium|Low), "
                    "explanation (string), preventive_actions (list of strings), executive_summary (string). "
                    "Do not execute or claim to execute remediation commands."
                )
                user_prompt = json.dumps(
                    {
                        "hostname": hostname,
                        "os_type": state.get("os_type"),
                        "findings": findings,
                        "runbooks": runbooks,
                    }
                )
                parsed = self.ollama.generate_json(system_prompt, user_prompt)
                return {
                    "evidence_analysis": str(parsed.get("evidence_analysis") or ""),
                    "risk_rank": str(parsed.get("risk_rank") or ""),
                    "explanation": str(parsed.get("explanation") or ""),
                    "preventive_actions": [str(x) for x in (parsed.get("preventive_actions") or [])],
                    "executive_summary": str(parsed.get("executive_summary") or ""),
                    "model_used": self.settings.ollama_model,
                }
            except Exception as exc:
                logger.warning("ollama_unavailable_using_grounded_fallback", hostname=hostname, error=str(exc))

        # Grounded deterministic fallback when Ollama is disabled or unreachable
        evidence_lines = [
            f"- [{f['severity']}] {f['metric_or_source']}: {f['evidence']}" for f in findings
        ]
        return {
            "evidence_analysis": "\n".join(evidence_lines),
            "model_used": "deterministic-fallback",
        }

    def _node_rank_risks(self, state: AnalysisState) -> AnalysisState:
        findings = state.get("findings", [])
        highest = max(
            (f.get("severity", "Low") for f in findings),
            key=lambda s: SEVERITY_ORDER.get(s, 1),
            default="Low",
        )
        llm_rank = state.get("risk_rank")
        if llm_rank in SEVERITY_ORDER and SEVERITY_ORDER[llm_rank] >= SEVERITY_ORDER[highest]:
            return {"risk_rank": llm_rank}
        return {"risk_rank": highest}

    def _node_generate_explanation_and_actions(self, state: AnalysisState) -> AnalysisState:
        findings = state.get("findings", [])
        runbooks = state.get("retrieved_runbooks", [])
        hostname = state.get("hostname", "unknown")

        # If Ollama already populated grounded explanation & actions, keep them if runbooks exist
        if (
            state.get("model_used") == self.settings.ollama_model
            and state.get("explanation")
            and state.get("preventive_actions")
        ):
            return {
                "explanation": state["explanation"],
                "preventive_actions": state["preventive_actions"],
            }

        findings_summary = "; ".join(f"{f['metric_or_source']} ({f['current_value']})" for f in findings)
        if not runbooks:
            return {
                "explanation": (
                    f"Detected {len(findings)} issue(s) on {hostname}: {findings_summary}. "
                    "No matching runbook exists in the knowledge base."
                ),
                "preventive_actions": [
                    "No matching runbook exists in the knowledge base. Engineer review required before action."
                ],
                "runbook_citations": [],
                "has_matching_runbook": False,
            }

        extracted_actions: list[str] = []
        for rb in runbooks:
            for line in rb["content"].splitlines():
                stripped = line.strip()
                if re.match(r"^\d+\.\s+", stripped):
                    extracted_actions.append(f"[{rb['filename']}] {re.sub(r'^\d+\.\s+', '', stripped)}")
        if not extracted_actions:
            extracted_actions = [
                f"[{runbooks[0]['filename']}] Follow documented diagnostic and preventive guidance (human approval required)."
            ]

        return {
            "explanation": (
                f"On {hostname} ({state.get('os_type')}), deterministic analysis flagged {len(findings)} "
                f"anomaly(s): {findings_summary}. Relevant guidance retrieved from {', '.join(state.get('runbook_citations', []))}."
            ),
            "preventive_actions": extracted_actions[:5],
        }

    def _node_generate_executive_summary(self, state: AnalysisState) -> AnalysisState:
        if state.get("model_used") == self.settings.ollama_model and state.get("executive_summary"):
            return {"executive_summary": state["executive_summary"]}
        hostname = state.get("hostname", "unknown")
        risk = state.get("risk_rank", "Medium")
        count = len(state.get("findings", []))
        citations = state.get("runbook_citations") or []
        rb_note = f"Matched runbooks: {', '.join(citations)}." if citations else "No matching runbook found."
        return {
            "executive_summary": (
                f"{hostname} is ranked {risk} risk with {count} verified anomaly finding(s). "
                f"{rb_note} Human engineer approval is required prior to remediation."
            )
        }
