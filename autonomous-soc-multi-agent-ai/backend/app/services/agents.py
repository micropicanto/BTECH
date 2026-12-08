from dataclasses import dataclass

from app.services.ollama import ollama_generate


@dataclass
class AgentFinding:
    agent: str
    finding: str
    evidence: list[str]


class LogAnalysisAgent:

    name = "Log Analysis Agent"

    def run(self, message):

        indicators = [
            "ssh",
            "login",
            "admin",
            "failed",
            "ip",
            "port",
            "script"
        ]

        evidence = []

        for indicator in indicators:

            if indicator in message.lower():

                evidence.append(
                    f"Observed indicator: {indicator}"
                )

        return AgentFinding(
            agent=self.name,
            finding=(
                "Extracted security-relevant "
                "indicators from the alert."
            ),
            evidence=evidence
        )


class ThreatIntelligenceAgent:

    name = "Threat Intelligence Agent"

    def run(self, message):

        return AgentFinding(
            agent=self.name,
            finding=(
                "CTI enrichment adapter executed; "
                "no external provider is configured in the MVP."
            ),
            evidence=[
                "External CTI provider not configured."
            ]
        )


class InvestigationAgent:

    name = "Investigation Agent"

    def run(self, message, triage_type):

        return AgentFinding(
            agent=self.name,
            finding=(
                f"Investigated the alert in the context "
                f"of {triage_type}."
            ),
            evidence=[
                f"Alert category: {triage_type}"
            ]
        )


class RiskAssessmentAgent:

    name = "Risk Assessment Agent"

    def run(self, priority, findings):

        return AgentFinding(
            agent=self.name,
            finding=(
                f"Risk assessed as {priority} using "
                "triage priority and collected evidence."
            ),
            evidence=[
                f"Triage priority: {priority}",
                f"Finding count: {len(findings)}"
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

    name = "Local Model Agent"

    def run(self, message, alert_type, priority):
        response = ollama_generate(
            "You are a SOC analyst. Return one concise sentence explaining "
            f"why this alert needs attention. Category: {alert_type}. "
            f"Priority: {priority}. Alert: {message}"
        )

        if response:
            return AgentFinding(
                agent=self.name,
                finding="Local language model produced an analyst explanation.",
                evidence=[f"Model explanation: {response}"],
            )

        return AgentFinding(
            agent=self.name,
            finding="Local language model unavailable; deterministic analysis used.",
            evidence=["Model fallback: Ollama was unavailable or disabled."],
        )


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
        priority
    ):

        # -------------------------------------------------
        # Stage 1: Specialized investigation agents
        # -------------------------------------------------

        findings = [

            self.log.run(message),

            self.cti.run(message),

            self.investigation.run(
                message,
                alert_type
            ),

            self.model.run(
                message,
                alert_type,
                priority
            ),
        ]

        # -------------------------------------------------
        # Stage 2: Risk assessment
        # -------------------------------------------------

        risk = self.risk.run(
            priority,
            findings
        )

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
            f"{alert_type} was triaged as "
            f"{priority}. Specialized agents "
            f"produced {len(evidence)} unique evidence items."
        )

        # -------------------------------------------------
        # Stage 7: Response recommendation
        # -------------------------------------------------

        recommendation = (
            "Validate the evidence and affected assets, "
            "then follow the organization's approved "
            "incident-response procedure. Critical response "
            "actions require human authorization."
        )

        return (
            verdict,
            priority,
            summary,
            recommendation,
            evidence
        )