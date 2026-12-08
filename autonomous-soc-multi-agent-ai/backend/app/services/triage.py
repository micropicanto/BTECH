from dataclasses import dataclass
import re


@dataclass
class TriageResult:

    alert_type: str

    priority: str

    confidence: float

    reason: str


class SLMTriageService:

    patterns = [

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
    ]


    def classify(self, text: str) -> TriageResult:

        normalized = text.lower()

        for (
            pattern,
            alert_type,
            priority,
            confidence
        ) in self.patterns:

            if re.search(pattern, normalized):

                return TriageResult(

                    alert_type=alert_type,

                    priority=priority,

                    confidence=confidence,

                    reason=(
                        "Matched security indicators associated "
                        f"with {alert_type.lower()}."
                    )
                )


        return TriageResult(

            alert_type="Suspicious Activity",

            priority="MEDIUM",

            confidence=0.62,

            reason=(
                "No high-confidence rule matched; "
                "forwarded for deeper investigation."
            )
        )