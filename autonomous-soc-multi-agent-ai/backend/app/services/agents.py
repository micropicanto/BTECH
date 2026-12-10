from dataclasses import dataclass
import ipaddress
import re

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

    def run(self, priority):

        return AgentFinding(
            agent=self.name,
            finding=f"Risk assessment assigned {priority} severity.",
            evidence=[
                f"Risk severity: {priority}; the classification score alone "
                "does not confirm malicious activity."
            ]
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

    name = "AI Model Agent"

    def run(self, message, source):
        inference = run_inference(message, source)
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


class Orchestrator:

    def __init__(self):

        self.log = LogAnalysisAgent()

        self.cti = ThreatIntelligenceAgent()

        self.investigation = InvestigationAgent()

        self.risk = RiskAssessmentAgent()

        self.report = ReportAgent()

        self.model = ModelAgent()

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
    ) -> InvestigationResult:
        score = confidence if triage_score is None else triage_score

        # -------------------------------------------------
        # Stage 1: Specialized investigation agents
        # -------------------------------------------------

        model_outcome = self.model.run(message, source)
        findings = [

            self.log.run(message, source),

            self.cti.run(message),

            self.investigation.run(
                alert_type,
                triage_reason,
                score,
                triage_classifier,
                triage_inference_mode,
                triage_model_id,
                triage_model_revision,
            ),

            model_outcome.finding,
        ]

        # -------------------------------------------------
        # Stage 2: Risk assessment
        # -------------------------------------------------

        risk = self.risk.run(priority)

        findings.append(risk)

        # -------------------------------------------------
        # Stage 3: Generate explainable report
        # -------------------------------------------------

        report = self.report.run(
            alert_type,
            priority,
            findings
        )

        findings.append(report)

        # -------------------------------------------------
        # Stage 4: Collect UNIQUE evidence
        # -------------------------------------------------

        evidence = []

        for finding in findings:

            for item in finding.evidence:

                if item not in evidence:

                    evidence.append(item)

        # -------------------------------------------------
        # Stage 5: Determine verdict
        # -------------------------------------------------

        if priority in {
            "HIGH",
            "CRITICAL"
        }:

            verdict = "LIKELY_MALICIOUS"

        else:

            verdict = "REQUIRES_REVIEW"

        # -------------------------------------------------
        # Stage 6: Generate investigation summary
        # -------------------------------------------------

        summary = (
            f"Alert from {source or 'unknown source'} was classified as "
            f"{alert_type} / {priority} by {triage_classifier}. "
            f"Classifier score: {score:.3f} (not a calibrated probability). "
            f"{triage_reason} This is automated triage, not confirmation "
            "of malicious activity."
        )

        recommendations = {
            "Brute Force": (
                "Review authentication logs for the reported account and "
                "source; determine whether any login succeeded and follow "
                "approved account-protection procedures."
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
                "Review recent privilege changes and related command or "
                "identity logs; confirm whether the activity was approved."
            ),
            "Suspicious Persistence": (
                "Validate the reported task, service, or startup entry, "
                "including its creator, executable path, timestamp, and "
                "whether it matches an approved change."
            ),
            "Potential Data Exfiltration": (
                "Review transfer logs for the destination, volume, timing, "
                "and authorization; preserve relevant evidence."
            ),
            "Phishing": (
                "Review the message sender, headers, links, and attachment "
                "metadata using approved procedures; do not open suspicious "
                "attachments."
            ),
        }

        recommendation = recommendations.get(
            alert_type,
            "Validate the reported event against the source asset's logs "
            "and expected baseline. Correlate timestamps and related "
            "activity before treating it as malicious.",
        )
        recommendation += (
            " This report is advisory; confirm findings before taking "
            "response actions."
        )

        inference = model_outcome.inference
        investigation_mode = (
            "ai_assisted"
            if inference.status == "success"
            else "rule_based"
            if inference.provider == "none"
            else "rule_based_fallback"
        )
        return InvestigationResult(
            verdict=verdict,
            risk_level=priority,
            summary=summary,
            recommendation=recommendation,
            evidence=evidence,
            ai_provider=inference.provider,
            ai_model=inference.model,
            investigation_mode=investigation_mode,
            inference_status=inference.status,
            ai_analysis=inference.analysis,
        )