"""Keep initial triage and later evidence-based guidance separately attributable."""
import re

RANSOM_NOTE = re.compile(r"\b(?:ransom (?:note|demand)|ransomware)\b",re.I)
ENCRYPTION = re.compile(r"\bencrypt(?:ed|ion|ing)\b",re.I)
NEGATED = re.compile(r"\b(?:no|without|simulat\w*|test drill|ruled out|false positive)\b",re.I)


def assessment(message, analysis, initial_recommendation):
    summary = analysis.get("summary") if analysis else None
    if RANSOM_NOTE.search(message) and ENCRYPTION.search(message) and not NEGATED.search(message):
        return dict(summary=summary or "Reported encryption and ransom indicators warrant ransomware review.",
                    recommendation="Review the reported encryption timeline, affected files, ransom artifacts and endpoint telemetry. Confirm the scope and recovery options with the incident lead.",
                    basis="Submitted alert reports encryption and ransom indicators")
    if analysis and analysis.get("recommendations"):
        return dict(summary=summary, recommendation=" ".join(analysis["recommendations"]),
                    basis="Model assessment · analyst validation required")
    return dict(summary=summary or "Analyst assessment pending.",recommendation=initial_recommendation,
                basis="Initial triage guidance")
