from dataclasses import dataclass, field


@dataclass(frozen=True)
class TriageCandidate:
    category: str
    score: float


@dataclass
class TriageResult:
    alert_type: str
    priority: str
    score: float
    reason: str
    classifier: str
    model_id: str
    model_revision: str
    inference_mode: str
    inference_status: str
    latency_ms: float | None = None
    candidates: list[TriageCandidate] = field(default_factory=list)
    uncertain: bool = False
    investigation_routed: bool = True
    routing_reason: str = "Triage failures remain eligible for investigation."
    rule_baseline_category: str | None = None
    rule_baseline_priority: str | None = None
    rule_baseline_score: float | None = None
    rule_baseline_reason: str | None = None

    @property
    def confidence(self) -> float:
        """Compatibility for callers of the legacy heuristic score field."""
        return self.score
