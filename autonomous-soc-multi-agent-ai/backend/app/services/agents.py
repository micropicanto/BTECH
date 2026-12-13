from dataclasses import dataclass
import ipaddress
import re
from uuid import uuid4

from app.schemas.ai import AIAnalysis
from app.services.inference import InferenceResult, run_inference


@dataclass
class AgentFinding:
    agent: str
    finding: str
    evidence: list[str]


@dataclass
class ModelOutcome:
    finding: AgentFinding
    inference: InferenceResult


@dataclass
class RiskAssessment:
    level: str
    rationale: str
    verdict: str
    requires_human_review: bool
    finding: AgentFinding


@dataclass
class InvestigationResult:
    verdict: str
    risk_level: str
    summary: str
    recommendation: str
    evidence: list[str]
    ai_provider: str
    ai_model: str | None
    investigation_mode: str
    inference_status: str
    ai_analysis: AIAnalysis | None
    investigation_id: str
    orchestration_engine: str
    graph_path: list[str]
    retrieval: dict | None
    execution_trace: list[dict]
    human_review_required: bool
    risk_rationale: str


class LogAnalysisAgent:

    name = "Log Analysis Agent"

    indicators = (
        "failed ssh",
        "failed login",
        "authentication failure",
        "admin",
        "port scan",
        "sql injection",
        "cross-site scripting",
        "xss",
        "malware",
        "ransomware",
        "scheduled task",
        "cron job",
        "startup entry",
        "outbound transfer",
        "data exfiltration",
        "phishing",
        "privilege escalation",
    )

    def run(self, message, source):
        normalized = message.lower()
        matched = [
            indicator
            for indicator in self.indicators
            if indicator in normalized
        ]

        evidence = [f"Reported alert source: {source or 'unknown'}"]

        if matched:
            evidence.append(
                "Literal indicators found in the submitted alert text: "
                + ", ".join(matched)
            )
        else:
            evidence.append(
                "No configured text indicators matched the submitted alert; "
                "this does not rule out suspicious activity."
            )

        return AgentFinding(
            agent=self.name,
            finding="Extracted literal indicators from the submitted alert.",
            evidence=evidence
        )


class ThreatIntelligenceAgent:

    name = "Threat Intelligence Agent"

    def run(self, message):
        ipv4_matches = re.findall(
            r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])",
            message,
        )
        valid_ips = []
        for candidate in ipv4_matches:
            try:
                valid_ips.append(str(ipaddress.ip_address(candidate)))
            except ValueError:
                continue

        evidence = []
        if valid_ips:
            evidence.append(
                "Extracted IP indicators from the submitted text: "
                + ", ".join(dict.fromkeys(valid_ips))
            )
        evidence.append(
            "Coverage limitation: external CTI provider is not configured."
        )
        return AgentFinding(
            agent=self.name,
            finding=(
                "Local indicator extraction completed; "
                "no external provider is configured."
            ),
            evidence=evidence
        )


class InvestigationAgent:

    name = "Investigation Agent"

    def run(
        self,
        triage_type,
        triage_reason,
        score,
        classifier,
        inference_mode,
        model_id,
        model_revision,
    ):
        score_label = (
            "uncalibrated SLM semantic score"
            if classifier == "slm"
            else "heuristic regex score"
        )
        provenance = [
            f"Triage classifier: {classifier} ({inference_mode})",
            f"Triage {score_label}: {score:.3f}",
        ]
        if model_id:
            provenance.append(
                f"Triage model: {model_id} "
                f"(revision {model_revision or 'unspecified'})"
            )

        return AgentFinding(
            agent=self.name,
            finding=(
                f"Applied the {classifier} triage result for {triage_type}."
            ),
            evidence=[
                f"Triage category: {triage_type}",
                f"Classification rationale: {triage_reason}",
                *provenance,
            ]
        )


class RiskAssessmentAgent:

    name = "Risk Assessment Agent"

    high_impact_indicators = (
        "ransomware",
        "data exfiltration",
        "unauthorized data transfer",
        "malware executed",
        "credential dump",
        "privilege escalation",
        "unauthorized admin account",
        "successful unauthorized login",
        "command and control",
    )

    def run(self, message, priority, observed_indicators):
        normalized = message.lower()
        high_impact = [
            indicator
            for indicator in self.high_impact_indicators
            if indicator in normalized
        ]
        if high_impact:
            level = "HIGH"
            rationale = (
                "The submitted alert text reports high-impact activity "
                f"({', '.join(high_impact)}); this report is not independently "
                "verified."
            )
        elif priority in {"HIGH", "CRITICAL"}:
            level = "MEDIUM"
            rationale = (
                f"Initial triage priority is {priority}, but no high-impact "
                "activity was independently corroborated; priority is not "
                "treated as a final verdict."
            )
        elif priority == "MEDIUM" or observed_indicators:
            level = "MEDIUM"
            rationale = (
                "The alert contains review-worthy indicators, but no "
                "independent telemetry or external intelligence is available."
            )
        else:
            level = "LOW"
            rationale = (
                "No high-impact indicator was observed in the submitted text; "
                "this does not rule out suspicious activity."
            )

        finding = AgentFinding(
            agent=self.name,
            finding=f"Assigned an advisory {level} investigation risk.",
            evidence=[
                f"Investigation risk: {level}. {rationale}",
                "Final verdict requires analyst review because this phase has "
                "no external CTI or cross-event corroboration.",
            ],
        )
        return RiskAssessment(
            level=level,
            rationale=rationale,
            verdict="REQUIRES_REVIEW",
            requires_human_review=True,
            finding=finding,
        )


class ReportAgent:

    name = "Report Agent"

    def run(self, alert_type, risk, findings):

        evidence = []

        for finding in findings:

            evidence.extend(
                finding.evidence
            )

        return AgentFinding(
            agent=self.name,
            finding=(
                f"Prepared an explainable incident "
                f"summary for {alert_type}."
            ),
            evidence=evidence
        )


class ModelAgent:

    name = "LLM Reasoning Agent"

    def run(self, message, source, passages=()):
        inference = run_inference(message, source, passages) if passages else run_inference(message, source)
        if inference.analysis:
            evidence = [
                "AI-generated assessment is advisory and not independently verified.",
                f"AI summary: {inference.analysis.summary}",
                *[
                    f"AI evidence: {item}"
                    for item in inference.analysis.evidence
                ],
                f"AI uncertainty: {inference.analysis.uncertainty}",
            ]
            finding = AgentFinding(
                agent=self.name,
                finding="AI generated a validated, structured assessment.",
                evidence=evidence,
            )
        else:
            finding = AgentFinding(
                agent=self.name,
                finding="No validated AI assessment was available.",
                evidence=[
                    "AI assessment unavailable "
                    f"({inference.status}); rule-based results are retained."
                ],
            )
        return ModelOutcome(finding=finding, inference=inference)


class DecisionRecommendationAgent:

    name = "Decision and Response Recommendation Engine"

    recommendations = {
        "Brute Force": (
            "Review authentication logs for the reported account and source; "
            "determine whether any login succeeded and follow approved "
            "account-protection procedures."
        ),
        "SQL Injection": (
            "Review the affected application request and related "
            "application/database logs; validate input handling and "
            "parameterized query controls."
        ),
        "Cross-Site Scripting": (
            "Review the affected page and request logs; validate output "
            "encoding and the relevant browser security controls."
        ),
        "Malware": (
            "Validate the detection and affected asset using endpoint "
            "telemetry; preserve evidence and follow the approved "
            "malware-response procedure."
        ),
        "Network Scanning": (
            "Check whether the source and scan activity were authorized; "
            "review affected services and relevant network logs."
        ),
        "Privilege Escalation": (
            "Review recent privilege changes and related command or identity "
            "logs; confirm whether the activity was approved."
        ),
        "Suspicious Persistence": (
            "Validate the reported task, service, or startup entry, including "
            "its creator, executable path, timestamp, and whether it matches "
            "an approved change."
        ),
        "Potential Data Exfiltration": (
            "Review transfer logs for the destination, volume, timing, and "
            "authorization; preserve relevant evidence."
        ),
        "Phishing": (
            "Review the message sender, headers, links, and attachment "
            "metadata using approved procedures; do not open suspicious "
            "attachments."
        ),
    }

    def run(self, alert_type, verdict):
        recommendation = self.recommendations.get(
            alert_type,
            "Validate the reported event against the source asset's logs and "
            "expected baseline. Correlate timestamps and related activity "
            "before treating it as malicious.",
        )
        recommendation += (
            " This report is advisory; confirm findings before taking "
            "response actions. No response action was executed."
        )
        finding = AgentFinding(
            agent=self.name,
            finding=(
                f"Selected {verdict}; analyst review is required before any "
                "response."
            ),
            evidence=[
                "Recommendations are advisory only; this engine has no "
                "capability to run commands or modify monitored systems."
            ],
        )
        return verdict, recommendation, finding


class Orchestrator:

    def __init__(self):

        self.log = LogAnalysisAgent()

        self.cti = ThreatIntelligenceAgent()

        self.investigation = InvestigationAgent()

        self.risk = RiskAssessmentAgent()

        self.report = ReportAgent()

        self.model = ModelAgent()
        self.decision = DecisionRecommendationAgent()
        from app.services.investigation_graph import build_investigation_graph

        self.graph = build_investigation_graph(self)

    def investigate(
        self,
        message,
        alert_type,
        priority,
        source="unknown",
        confidence=0.0,
        triage_reason="No triage rationale supplied.",
        triage_classifier="regex",
        triage_score=None,
        triage_inference_mode="regex_baseline",
        triage_model_id="regex-rule-baseline",
        triage_model_revision="rules-v1",
        triage_uncertain=False,
        investigation_routed=True,
        automatic=False,
        alert_id=None,
        investigation_id=None,
    ) -> InvestigationResult:
        score = confidence if triage_score is None else triage_score
        investigation_id = investigation_id or str(uuid4())
        from app.services.investigation_graph import create_initial_state

        initial_state = create_initial_state(
            alert_id=alert_id,
            investigation_id=investigation_id,
            message=message,
            alert_type=alert_type,
            priority=priority,
            source=source,
            triage_confidence=score,
            triage_reason=triage_reason,
            triage_classifier=triage_classifier,
            triage_inference_mode=triage_inference_mode,
            triage_model_id=triage_model_id,
            triage_model_revision=triage_model_revision,
            triage_uncertain=triage_uncertain,
            investigation_routed=investigation_routed,
            manual_override=not automatic,
        )
        state = self.graph.invoke(
            initial_state,
            config={"recursion_limit": 16},
        )
        trace = state["execution_trace"]
        return InvestigationResult(
            verdict=state["verdict"],
            risk_level=state["risk_level"],
            summary=state["summary"],
            recommendation=state["recommendation"],
            evidence=state["report_evidence"],
            ai_provider=state["ai_provider"],
            ai_model=state["ai_model"],
            investigation_mode=state["investigation_mode"],
            inference_status=state["inference_status"],
            ai_analysis=state["ai_analysis"],
            investigation_id=investigation_id,
            orchestration_engine="langgraph",
            graph_path=state["graph_path"],
            execution_trace=trace,
            retrieval=state.get("retrieval", {"status":"skipped","reason":"Retrieval disabled or route skipped","passages":[]}),
            human_review_required=state["human_review_required"],
            risk_rationale=state["risk_rationale"],
        )