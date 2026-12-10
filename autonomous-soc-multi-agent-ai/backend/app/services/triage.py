from dataclasses import replace
import logging
import re
from time import perf_counter

from app.core.config import settings
from app.services.slm import SLMTriageService
from app.services.triage_types import TriageCandidate, TriageResult


logger = logging.getLogger(__name__)


class RuleBasedTriageService:
    """Deterministic regex classifier retained as a fallback and baseline."""

    patterns = (

        (
            r"\b(?:scheduled task|cron job|startup entry|service installation)\b",
            "Suspicious Persistence",
            "HIGH",
            0.88
        ),

        (
            r"\b(?:data exfiltration|exfiltrated data|unusual outbound "
            r"(?:data )?(?:transfer|upload)|large outbound transfer)\b",
            "Potential Data Exfiltration",
            "HIGH",
            0.89
        ),

        (
            r"\b(?:phishing|credential harvesting|suspicious email attachment)\b",
            "Phishing",
            "HIGH",
            0.90
        ),

        (
            r"(failed|failure).*(ssh|login|authentication)"
            r"|ssh.*(failed|attempt)",
            "Brute Force",
            "HIGH",
            0.94
        ),

        (
            r"(sql\s*injection|union\s+select|or\s+1=1)",
            "SQL Injection",
            "HIGH",
            0.96
        ),

        (
            r"(xss|<script>|javascript:)",
            "Cross-Site Scripting",
            "HIGH",
            0.95
        ),

        (
            r"(malware|ransomware|trojan)",
            "Malware",
            "CRITICAL",
            0.97
        ),

        (
            r"(port scan|nmap|scan detected)",
            "Network Scanning",
            "MEDIUM",
            0.90
        ),

        (
            r"(privilege escalation|sudo.*unexpected)",
            "Privilege Escalation",
            "CRITICAL",
            0.93
        )
    )

    def classify(self, text: str) -> TriageResult:
        started = perf_counter()
        normalized = text.lower()
        for pattern, alert_type, priority, score in self.patterns:
            if re.search(pattern, normalized):
                return TriageResult(
                    alert_type=alert_type,
                    priority=priority,
                    score=score,
                    reason=(
                        "Matched security indicators associated "
                        f"with {alert_type.lower()}."
                    ),
                    classifier="regex",
                    model_id="regex-rule-baseline",
                    model_revision="rules-v1",
                    inference_mode="regex_baseline",
                    inference_status="baseline",
                    latency_ms=(perf_counter() - started) * 1000,
                    candidates=[TriageCandidate(alert_type, score)],
                )
        return TriageResult(
            alert_type="Suspicious Activity",
            priority="MEDIUM",
            score=0.62,
            reason=(
                "No specific regex pattern matched; "
                "forwarded for deeper investigation."
            ),
            classifier="regex",
            model_id="regex-rule-baseline",
            model_revision="rules-v1",
            inference_mode="regex_baseline",
            inference_status="baseline",
            latency_ms=(perf_counter() - started) * 1000,
            candidates=[TriageCandidate("Suspicious Activity", 0.62)],
        )


class AlertTriageService:
    """Runs the SLM first and applies conservative investigation routing."""

    _priority_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    _category_priority = {
        "Benign Activity": "LOW",
        "Network Scanning": "MEDIUM",
        "Suspicious Activity": "MEDIUM",
        "Unknown / Ambiguous Activity": "MEDIUM",
        "Brute Force": "HIGH",
        "Cross-Site Scripting": "HIGH",
        "Phishing": "HIGH",
        "Potential Data Exfiltration": "HIGH",
        "SQL Injection": "HIGH",
        "Suspicious Persistence": "HIGH",
        "Malware": "CRITICAL",
        "Privilege Escalation": "CRITICAL",
    }

    def __init__(self):
        self.rule_baseline = RuleBasedTriageService()
        self.slm = SLMTriageService()

    def classify(self, text: str) -> TriageResult:
        baseline = self.rule_baseline.classify(text)
        if not settings.slm_enabled:
            return self._fallback(baseline, "disabled")

        try:
            result = self.slm.classify(text)
        except Exception as error:
            logger.warning(
                "SLM triage failed; using regex baseline (error_type=%s)",
                type(error).__name__,
            )
            return self._fallback(
                baseline,
                "timeout" if isinstance(error, TimeoutError) else "error",
            )

        result.rule_baseline_category = baseline.alert_type
        result.rule_baseline_priority = baseline.priority
        result.rule_baseline_score = baseline.score
        result.rule_baseline_reason = baseline.reason

        top_score = result.score
        second_score = result.candidates[1].score if len(result.candidates) > 1 else 0
        margin = top_score - second_score
        result.uncertain = (
            result.alert_type == "Unknown / Ambiguous Activity"
            or top_score < settings.slm_uncertainty_score_threshold
            or margin < settings.slm_uncertainty_margin_threshold
        )

        rule_override = baseline.priority in {"HIGH", "CRITICAL"}
        can_filter_benign = (
            result.alert_type == "Benign Activity"
            and not result.uncertain
            and top_score >= settings.slm_benign_score_threshold
            and margin >= settings.slm_benign_margin_threshold
            and not rule_override
        )
        if can_filter_benign:
            result.priority = "LOW"
            result.investigation_routed = False
            result.routing_reason = (
                "High-scoring, well-separated benign classification; "
                "stored for review without automatic Groq investigation. "
                "Manual investigation remains available."
            )
            return result

        model_priority = self._category_priority.get(
            result.alert_type, "MEDIUM"
        )
        result.priority = max(
            (model_priority, baseline.priority),
            key=self._priority_rank.__getitem__,
        )
        result.investigation_routed = True
        if rule_override:
            result.routing_reason = (
                f"The regex baseline independently matched {baseline.priority} "
                "risk indicators; deeper investigation is required regardless "
                "of the SLM category."
            )
        elif result.uncertain:
            result.routing_reason = (
                "The SLM classification is uncertain; route for deeper "
                "investigation."
            )
        elif result.alert_type == "Benign Activity":
            result.routing_reason = (
                "The benign score or separation did not meet the conservative "
                "filter threshold; route for review."
            )
        else:
            result.routing_reason = (
                f"{result.priority} risk classification remains eligible for "
                "deeper investigation."
            )

        if result.priority != model_priority:
            result.reason = (
                f"{result.reason} Severity is raised to {result.priority} "
                "because the independent regex baseline matched "
                f"{baseline.alert_type}."
            )
        return result

    def _fallback(self, baseline: TriageResult, status: str) -> TriageResult:
        return replace(
            baseline,
            inference_mode="regex_fallback",
            inference_status=status,
            uncertain=(
                status != "disabled"
                or baseline.alert_type == "Suspicious Activity"
            ),
            investigation_routed=True,
            routing_reason=(
                "The SLM was unavailable or disabled; the regex baseline "
                "was used and the alert remains eligible for investigation."
            ),
            rule_baseline_category=baseline.alert_type,
            rule_baseline_priority=baseline.priority,
            rule_baseline_score=baseline.score,
            rule_baseline_reason=baseline.reason,
        )

    def status(self) -> dict:
        return self.slm.status(enabled=settings.slm_enabled)


triage_service = AlertTriageService()