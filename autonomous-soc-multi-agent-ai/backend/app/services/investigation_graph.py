import logging
from operator import add
from time import perf_counter
from typing import Annotated, Any, Callable, Literal, TypedDict, cast

from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, ConfigDict, Field

from app.services.agents import AgentFinding, RiskAssessmentAgent
from app.services.inference import provider_configuration
from app.knowledge import retrieval as knowledge
from app.knowledge.grounding import ground


logger = logging.getLogger(__name__)


class InvestigationInput(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        allow_inf_nan=False,
    )

    alert_id: int | None = Field(default=None, ge=1)
    investigation_id: str = Field(min_length=1, max_length=64)
    message: str = Field(min_length=3, max_length=10000)
    alert_type: str = Field(min_length=1, max_length=100)
    priority: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    source: str = Field(default="unknown", max_length=100)
    triage_confidence: float = Field(default=0.0, ge=0, le=1)
    triage_reason: str = Field(
        default="No triage rationale supplied.",
        max_length=1000,
    )
    triage_classifier: str = Field(default="regex", max_length=32)
    triage_inference_mode: str = Field(
        default="regex_baseline",
        max_length=32,
    )
    triage_model_id: str = Field(
        default="regex-rule-baseline",
        max_length=160,
    )
    triage_model_revision: str = Field(
        default="rules-v1",
        max_length=64,
    )
    triage_uncertain: bool = False
    investigation_routed: bool = True
    manual_override: bool = True


class TraceEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    node_name: str = Field(min_length=1, max_length=100)
    order: int = Field(ge=1)
    status: Literal["completed", "skipped", "unavailable", "failed"]
    elapsed_ms: float = Field(ge=0)
    selected_branch: str | None = Field(default=None, max_length=64)
    details: str = Field(default="", max_length=500)
    error_type: str | None = Field(default=None, max_length=100)


class InvestigationState(TypedDict, total=False):
    alert_id: int | None
    investigation_id: str
    message: str
    alert_type: str
    priority: str
    source: str
    triage: dict[str, Any]
    manual_override: bool
    investigation_routed: bool
    retrieval: dict
    cti: list[dict]
    observed_indicators: list[str]
    log_findings: list[dict[str, Any]]
    threat_intelligence_findings: list[dict[str, Any]]
    correlation: dict
    related_event_findings: list[str]
    investigation_findings: list[dict[str, Any]]
    llm_findings: list[dict[str, Any]]
    ai_analysis: Any
    hypotheses: list[dict[str, Any]]
    missing_information: list[str]
    uncertainty: str
    ai_provider: str
    ai_model: str | None
    inference_status: str
    investigation_mode: str
    route_decision: str
    risk_level: str
    risk_rationale: str
    risk_findings: list[dict[str, Any]]
    verdict: str
    human_review_required: bool
    recommendation: str
    decision_findings: list[dict[str, Any]]
    summary: str
    report_evidence: list[str]
    graph_path: list[str]
    execution_trace: Annotated[list[dict[str, Any]], add]
    errors: Annotated[list[dict[str, str]], add]


def create_initial_state(**values: Any) -> InvestigationState:
    validated = InvestigationInput.model_validate(values)
    provider = provider_configuration()
    state = validated.model_dump()
    state.update(
        {
            "triage": {
                "category": validated.alert_type,
                "priority": validated.priority,
                "score": validated.triage_confidence,
                "reason": validated.triage_reason,
                "classifier": validated.triage_classifier,
                "inference_mode": validated.triage_inference_mode,
                "model_id": validated.triage_model_id,
                "model_revision": validated.triage_model_revision,
                "uncertain": validated.triage_uncertain,
                "investigation_routed": validated.investigation_routed,
            },
            "observed_indicators": [],
            "log_findings": [],
            "threat_intelligence_findings": [],
            "related_event_findings": [],
            "investigation_findings": [],
            "llm_findings": [],
            "ai_analysis": None,
            "hypotheses": [],
            "missing_information": [],
            "uncertainty": "",
            "ai_provider": str(provider["provider"]),
            "ai_model": provider["model"],
            "inference_status": "not_run",
            "investigation_mode": "rule_based",
            "route_decision": "",
            "risk_level": "MEDIUM",
            "risk_rationale": "",
            "risk_findings": [],
            "verdict": "REQUIRES_REVIEW",
            "human_review_required": True,
            "recommendation": "",
            "decision_findings": [],
            "summary": "",
            "report_evidence": [],
            "graph_path": [],
            "execution_trace": [],
            "errors": [],
        }
    )
    return cast(InvestigationState, state)


def _finding_dict(finding: AgentFinding) -> dict[str, Any]:
    return {
        "agent": finding.agent,
        "finding": finding.finding,
        "evidence": finding.evidence,
    }


def _finding_from_dict(value: dict[str, Any]) -> AgentFinding:
    return AgentFinding(
        agent=str(value["agent"]),
        finding=str(value["finding"]),
        evidence=list(value["evidence"]),
    )


def _execute_node(
    state: InvestigationState,
    node_name: str,
    operation: Callable[[], dict[str, Any]],
    fallback: Callable[[], dict[str, Any]],
) -> dict[str, Any]:
    started = perf_counter()
    error_type = None
    try:
        updates = operation()
    except Exception as error:
        error_type = type(error).__name__
        logger.error(
            "LangGraph node failed (node=%s, error_type=%s)",
            node_name,
            error_type,
        )
        updates = fallback()
        updates.setdefault("errors", []).append(
            {
                "node_name": node_name,
                "error_type": error_type,
                "message": "Node failed; deterministic fallback was retained.",
            }
        )
        status = "failed"
        details = updates.pop(
            "_trace_details",
            "Node failed; deterministic fallback was retained.",
        )
        selected_branch = updates.pop("_selected_branch", None)
        extra_events = updates.pop("_extra_trace_events", [])
    else:
        status = updates.pop("_trace_status", "completed")
        details = updates.pop("_trace_details", "")
        selected_branch = updates.pop("_selected_branch", None)
        extra_events = updates.pop("_extra_trace_events", [])

    elapsed = (perf_counter() - started) * 1000
    trace = [
        TraceEvent(
            node_name=node_name,
            order=len(state.get("execution_trace", [])) + 1,
            status=status,
            elapsed_ms=elapsed,
            selected_branch=selected_branch,
            details=details,
            error_type=error_type,
        ).model_dump(mode="json")
    ]
    for event in extra_events:
        trace.append(
            TraceEvent(
                node_name=event["node_name"],
                order=len(state.get("execution_trace", [])) + len(trace) + 1,
                status=event["status"],
                elapsed_ms=0,
                details=event["details"],
            ).model_dump(mode="json")
        )
    updates["execution_trace"] = trace
    return updates


def _requires_llm(
    state: InvestigationState,
    risk_agent: RiskAssessmentAgent,
) -> bool:
    critical_indicator = any(
        item in state["message"].lower()
        for item in risk_agent.high_impact_indicators
    )
    triage = state["triage"]
    return bool(
        state["manual_override"]
        or state["investigation_routed"]
        or triage["uncertain"]
        or state["priority"] in {"HIGH", "CRITICAL"}
        or state["alert_type"] in {"Unknown", "Suspicious Activity"}
        or critical_indicator
    )


def build_investigation_graph(orchestrator):
    def log_analysis(state: InvestigationState) -> dict[str, Any]:
        def operation():
            finding = orchestrator.log.run(state["message"], state["source"])
            return {
                "log_findings": [_finding_dict(finding)],
                "observed_indicators": [
                    item
                    for item in finding.evidence
                    if item.startswith("Literal indicators found")
                ],
            }

        def fallback():
            return {
                "log_findings": [],
                "observed_indicators": [
                    "Log analysis was unavailable; no indicators were extracted."
                ],
            }

        return _execute_node(state, "Log Analysis Agent", operation, fallback)

    def threat_intelligence(state: InvestigationState) -> dict[str, Any]:
        def operation():
            rows = orchestrator.cti.run(state["message"])
            verified = [r for r in rows if r["status"] in {"reported","no_detections","unknown"}]
            detail = f"{len(rows)} indicator/provider observations; {len(verified)} provider results."
            evidence = [
                f"{r['provider']} · {r['kind']} {r['indicator']} · {r['status']} · {r['detail']}"
                + (f" · {r['checked_at']}" if r.get("checked_at") else "")
                for r in rows
            ]
            return {"cti":rows, "threat_intelligence_findings":[_finding_dict(
                        AgentFinding("Threat Intelligence Agent",detail,evidence))],
                    "_trace_status":"completed" if verified else "unavailable" if rows else "skipped",
                    "_trace_details":detail}

        def fallback():
            return {
                "threat_intelligence_findings": [],
                "observed_indicators": state["observed_indicators"],
            }

        return _execute_node(
            state,
            "Threat Intelligence Agent",
            operation,
            fallback,
        )

    def related_event_analysis(state: InvestigationState) -> dict[str, Any]:
        def operation():
            from app.services.correlation import analyze
            data = analyze(state.get("alert_id"))
            details = f"{data['status']} · {data['reason']}"
            return {"correlation":data, "related_event_findings":[details],
                    "_trace_status":"unavailable" if data["status"]=="unavailable" else "completed",
                    "_trace_details":details}

        return _execute_node(state, "Related Event Analysis Agent", operation,
            lambda: {"correlation":{"status":"unavailable","timeline":[],"reason":"Event query failed"},
                     "related_event_findings":["Correlation unavailable. Review source logs."]})

    def investigation(state: InvestigationState) -> dict[str, Any]:
        def operation():
            triage = state["triage"]
            finding = orchestrator.investigation.run(
                triage["category"],
                triage["reason"],
                triage["score"],
                triage["classifier"],
                triage["inference_mode"],
                triage["model_id"],
                triage["model_revision"],
            )
            correlation = state.get("correlation",{})
            if correlation.get("status")=="strong":
                finding.evidence.append("Potentially related alerts " + ", ".join(
                    f"#{e['alert_id']} ({e['stage']})" for e in correlation["timeline"]))
            run_llm = _requires_llm(state, orchestrator.risk)
            branch = "llm_reasoning" if run_llm else "rule_based_only"
            extra_trace = [] if run_llm else [
                {
                    "node_name": "LLM Reasoning Agent",
                    "status": "skipped",
                    "details": (
                        "Conditional route selected rule-based-only "
                        "investigation; manual investigation remains available."
                    ),
                }
            ]
            return {
                "investigation_findings": [_finding_dict(finding)],
                "route_decision": branch,
                "_selected_branch": branch,
                "_extra_trace_events": extra_trace,
                "_trace_details": (
                    "Manual override or conservative triage policy selected "
                    f"{branch}."
                ),
            }

        def fallback():
            run_llm = _requires_llm(state, orchestrator.risk)
            branch = "llm_reasoning" if run_llm else "rule_based_only"
            extra_trace = [] if run_llm else [
                {
                    "node_name": "LLM Reasoning Agent",
                    "status": "skipped",
                    "details": (
                        "Conditional route selected rule-based-only "
                        "investigation; manual investigation remains available."
                    ),
                }
            ]
            return {
                "investigation_findings": [],
                "route_decision": branch,
                "_selected_branch": branch,
                "_trace_details": (
                    "Investigation Agent failed; conservative policy selected "
                    f"{branch}."
                ),
                "_extra_trace_events": extra_trace,
            }

        return _execute_node(
            state,
            "Investigation Agent",
            operation,
            fallback,
        )

    def retrieve(state):
        def operation():
            result = knowledge.search(state["message"][:2048])
            status = {"success":"completed","no_match":"completed","timeout":"failed","unavailable":"unavailable"}[result["status"]]
            return {"retrieval":ground(result,state["message"]), "_trace_status":status,
                    "_trace_details":result["status"] + " · " + (result["reason"] or f"{len(result['passages'])} passages")}
        return _execute_node(state,"Knowledge Retrieval",operation,
            lambda: {"retrieval":{"status":"unavailable","reason":"Retrieval failed","passages":[]}})

    def llm_reasoning(state: InvestigationState) -> dict[str, Any]:
        def operation():
            retrieval = state.get("retrieval")
            passages = (retrieval or {}).get("passages", [])
            findings = [r for r in state.get("cti",[]) if r["status"] in {"reported","no_detections","unknown"}]
            message = state["message"]
            context_rows = state.get("correlation",{}).get("timeline",[])
            if len(context_rows)>1 and all(e.get("occurred_at") for e in context_rows):
                context_rows = sorted(context_rows, key=lambda e:e["occurred_at"])
                message += "\nEvent-time order (never reorder or infer missing times). Verify independently: " + str([
                    (e["alert_id"],e["stage"],e["occurred_at"],e.get("shared",[])) for e in context_rows[:12]])
            if findings:
                context = [f"{r['provider']} for {r['indicator']}: {r['detail']}" for r in findings[:8]]
                message += "\nExternal reputation context (historical provider observations, neither proof of compromise nor assurance of safety): " + " | ".join(context)
            args = (message, state["source"])
            outcome = orchestrator.model.run(*args, passages) if passages else orchestrator.model.run(*args)
            inference = outcome.inference
            analysis = inference.analysis
            if analysis:
                hypotheses = [
                    item.model_dump(mode="json")
                    for item in analysis.hypotheses
                ]
                missing_information = list(analysis.missing_information)
                uncertainty = analysis.uncertainty
                status = "completed"
                details = (
                    "Provider response passed structured schema validation; "
                    "assessment remains advisory."
                )
            else:
                hypotheses = []
                missing_information = []
                uncertainty = (
                    "Structured LLM analysis is unavailable; rule-based "
                    "findings are retained."
                )
                status = "unavailable"
                details = (
                    f"LLM inference unavailable ({inference.status}); "
                    "rule-based findings are retained."
                )
            mode = (
                "ai_assisted"
                if inference.status == "success"
                else "rule_based"
                if inference.provider == "none"
                else "rule_based_fallback"
            )
            return {
                **({"retrieval":ground(retrieval,state["message"],analysis.source_selections if analysis else [])} if retrieval else {}),
                "llm_findings": [_finding_dict(outcome.finding)],
                "ai_analysis": analysis.model_copy(update={"source_selections":[]}) if analysis else None,
                "hypotheses": hypotheses,
                "missing_information": missing_information,
                "uncertainty": uncertainty,
                "ai_provider": inference.provider,
                "ai_model": inference.model,
                "inference_status": inference.status,
                "investigation_mode": mode,
                "_trace_status": status,
                "_trace_details": details,
            }

        def fallback():
            configuration = provider_configuration()
            return {
                "llm_findings": [
                    {
                        "agent": "LLM Reasoning Agent",
                        "finding": "No validated AI assessment was available.",
                        "evidence": [
                            "LLM node failed; rule-based results are retained."
                        ],
                    }
                ],
                "ai_provider": str(configuration["provider"]),
                "ai_model": configuration["model"],
                "inference_status": "node_failed",
                "investigation_mode": "rule_based_fallback",
                "uncertainty": (
                    "LLM node failed; no AI-generated assessment is available."
                ),
            }

        return _execute_node(
            state,
            "LLM Reasoning Agent",
            operation,
            fallback,
        )

    def risk_assessment(state: InvestigationState) -> dict[str, Any]:
        def operation():
            assessment = orchestrator.risk.run(
                state["message"],
                state["priority"],
                state["observed_indicators"],
            )
            data = state.get("correlation",{})
            factors = [f"Initial priority {state['priority']}.", assessment.rationale]
            if data.get("status")=="strong":
                events = sorted(data["timeline"], key=lambda e:e.get("occurred_at") or "")
                ordered = [e.get("stage") or "Unclassified" for e in events]
                stages = set(ordered)
                if len(stages)>1 and stages.intersection({"Privilege change","File transfer"}):
                    assessment.level = "HIGH"
                elif assessment.level=="LOW":
                    assessment.level = "MEDIUM"
                if all(e.get("occurred_at") for e in events) and len({e["occurred_at"] for e in events}) == len(events):
                    factors.append("Possible sequence across matching entities: " + " → ".join(ordered) + ". Verify event ownership and authorization.")
                else:
                    factors.append("Related observations. Relative order is uncertain.")
            else:
                factors.append(data.get("reason","Correlation unavailable."))
            if state["priority"] in ("HIGH","CRITICAL"):
                factors.append("Keep the initial alert visible for human review. Reported severity alone is not independent corroboration.")
            if any(r["status"]=="no_detections" for r in state.get("cti",[])):
                factors.append("Zero detections do not establish benign activity or reduce assessed risk.")
            if any(r["status"]=="reported" for r in state.get("cti",[])):
                factors.append("External reports require independent corroboration.")
            if (state.get("retrieval") or {}).get("mappings"):
                factors.append("Retrieved ATT&CK definitions support possible techniques only.")
            if state.get("missing_information"):
                factors.append("Investigation gaps: " + " ".join(state["missing_information"][:2]))
            assessment.rationale = " ".join(factors)
            assessment.finding.evidence[0] = f"Investigation risk: {assessment.level}. {assessment.rationale}"
            return {
                "risk_level": assessment.level,
                "risk_rationale": assessment.rationale,
                "verdict": assessment.verdict,
                "human_review_required": assessment.requires_human_review,
                "risk_findings": [_finding_dict(assessment.finding)],
            }

        return _execute_node(
            state,
            "Risk Assessment Agent",
            operation,
            lambda: {
                "risk_level": "MEDIUM",
                "risk_rationale": (
                    "Risk assessment failed; analyst review is required."
                ),
                "verdict": "REQUIRES_REVIEW",
                "human_review_required": True,
                "risk_findings": [],
            },
        )

    def report_generation(state: InvestigationState) -> dict[str, Any]:
        def operation():
            findings = [
                _finding_from_dict(finding)
                for key in (
                    "log_findings",
                    "threat_intelligence_findings",
                    "related_event_findings",
                    "investigation_findings",
                    "llm_findings",
                    "risk_findings",
                )
                for finding in state.get(key, [])
                if isinstance(finding, dict)
            ]
            if state["related_event_findings"]:
                findings.append(
                    AgentFinding(
                        agent="Related Event Analysis Agent",
                        finding="Reviewed event correlation evidence.",
                        evidence=state["related_event_findings"],
                    )
                )
            report = orchestrator.report.run(
                state["alert_type"],
                state["risk_level"],
                findings,
            )
            evidence = []
            for finding in findings:
                for item in finding.evidence:
                    if item not in evidence:
                        evidence.append(item)
            for item in report.evidence:
                if item not in evidence:
                    evidence.append(item)
            triage = state["triage"]
            summary = (
                f"Alert from {state['source'] or 'unknown source'} was "
                f"classified as {state['alert_type']} / {state['priority']} "
                f"by {triage['classifier']}. Classifier score: "
                f"{triage['score']:.3f} (not a calibrated probability). "
                f"{triage['reason']} Investigation risk is "
                f"{state['risk_level']}; the final verdict is "
                f"{state['verdict']}. {report.finding} "
                "Submitted alert content and AI hypotheses are not "
                "independently verified."
            )
            return {
                "summary": summary,
                "report_evidence": evidence,
            }

        return _execute_node(
            state,
            "Report Generation Agent",
            operation,
            lambda: {
                "summary": (
                    "Report generation failed; all available findings are "
                    "unverified and analyst review is required."
                ),
                "report_evidence": [
                    "Report generation failed; inspect the saved execution trace."
                ],
            },
        )

    def decision_recommendation(state: InvestigationState) -> dict[str, Any]:
        def operation():
            verdict, recommendation, finding = orchestrator.decision.run(
                state["alert_type"],
                state["verdict"],
            )
            from app.services.assessment import assessment
            analysis = state.get("ai_analysis")
            recommendation = assessment(state["message"], analysis.model_dump() if analysis else None,
                                        recommendation)["recommendation"]
            if state.get("correlation",{}).get("status")=="strong":
                recommendation += " Validate the candidate sequence against host audit records, session identifiers and approved changes before response."
            evidence = list(state["report_evidence"])
            evidence.extend(
                item for item in finding.evidence if item not in evidence
            )
            path = [
                event["node_name"]
                for event in state["execution_trace"]
                if event["status"] != "skipped"
            ]
            path.append("Decision and Response Recommendation Engine")
            return {
                "verdict": verdict,
                "recommendation": recommendation,
                "human_review_required": True,
                "decision_findings": [_finding_dict(finding)],
                "report_evidence": evidence,
                "graph_path": path,
            }

        return _execute_node(
            state,
            "Decision and Response Recommendation Engine",
            operation,
            lambda: {
                "verdict": "REQUIRES_REVIEW",
                "recommendation": (
                    "Analyst review is required. Validate the submitted alert "
                    "against approved telemetry before taking any action."
                ),
                "human_review_required": True,
                "decision_findings": [],
                "graph_path": [
                    event["node_name"]
                    for event in state["execution_trace"]
                    if event["status"] != "skipped"
                ]
                + ["Decision and Response Recommendation Engine"],
            },
        )

    def investigation_route(state: InvestigationState) -> str:
        return state["route_decision"]

    builder = StateGraph(InvestigationState)
    rag_enabled = knowledge.backend() in {"chroma","pgvector"}
    if rag_enabled:
        builder.add_node("knowledge_retrieval", retrieve)
        builder.add_edge("knowledge_retrieval", "llm_reasoning")
    builder.add_node("log_analysis", log_analysis)
    builder.add_node("threat_intelligence", threat_intelligence)
    builder.add_node("related_event_analysis", related_event_analysis)
    builder.add_node("investigation", investigation)
    builder.add_node("llm_reasoning", llm_reasoning)
    builder.add_node("risk_assessment", risk_assessment)
    builder.add_node("report_generation", report_generation)
    builder.add_node("decision_recommendation", decision_recommendation)
    builder.add_edge(START, "log_analysis")
    builder.add_edge("log_analysis", "threat_intelligence")
    builder.add_edge("threat_intelligence", "related_event_analysis")
    builder.add_edge("related_event_analysis", "investigation")
    builder.add_conditional_edges(
        "investigation",
        investigation_route,
        {
            "llm_reasoning": "knowledge_retrieval" if rag_enabled else "llm_reasoning",
            "rule_based_only": "risk_assessment",
        },
    )
    builder.add_edge("llm_reasoning", "risk_assessment")
    builder.add_edge("risk_assessment", "report_generation")
    builder.add_edge("report_generation", "decision_recommendation")
    builder.add_edge("decision_recommendation", END)
    return builder.compile()
