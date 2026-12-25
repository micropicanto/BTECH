from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.ai import AIAnalysis


class TriageCandidateRead(BaseModel):
    category: str
    score: float = Field(ge=0, le=1)


class AgentExecutionTraceRead(BaseModel):
    node_name: str
    order: int = Field(ge=1)
    status: Literal["completed", "skipped", "unavailable", "failed"]
    elapsed_ms: float = Field(ge=0)
    selected_branch: str | None = None
    details: str = ""
    error_type: str | None = None


class AlertCreate(BaseModel):
    model_config = ConfigDict(json_schema_extra={"examples":[{"source":"lab","raw_message":"Failed login on lab-server from 192.0.2.10"}]})

    source: str = Field(default="manual", max_length=100)

    raw_message: str = Field(min_length=3, max_length=10000)

    @field_validator("source", "raw_message")
    @classmethod
    def strip_text(cls, value: str) -> str:
        return value.strip()

    @field_validator("raw_message")
    @classmethod
    def reject_blank_message(cls, value: str) -> str:
        if not value:
            raise ValueError("raw_message must not be blank")
        return value


class AlertRead(BaseModel):
    source_event_id: str | None = None
    wazuh: dict | None = None
    case_id: str | None = None

    id: int

    source: str

    raw_message: str

    alert_type: str

    priority: str

    confidence: float

    status: str

    reason: str

    triage_classifier: str | None = None

    triage_model_id: str | None = None

    triage_model_revision: str | None = None

    triage_inference_mode: str | None = None

    triage_inference_status: str | None = None

    triage_score: float | None = None

    triage_candidates: list[TriageCandidateRead] | None = None

    triage_uncertain: bool | None = None

    investigation_routed: bool | None = None

    routing_reason: str | None = None

    triage_latency_ms: float | None = None

    rule_baseline_category: str | None = None

    rule_baseline_priority: str | None = None

    rule_baseline_score: float | None = None

    rule_baseline_reason: str | None = None

    auto_investigation_status: str | None = None

    latest_risk_level: str | None = None

    latest_verdict: str | None = None

    latest_investigation_id: str | None = None

    latest_human_review_required: bool | None = None

    created_at: datetime

    model_config = ConfigDict(
        from_attributes=True
    )


class InvestigationRead(BaseModel):
    created_at: datetime | None = None

    alert: AlertRead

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

    investigation_id: str | None = None

    orchestration_engine: str | None = None

    graph_path: list[str] = Field(default_factory=list)

    cti: list[dict] = Field(default_factory=list)
    assessment: dict | None = None
    correlation: dict | None = None
    retrieval: dict | None = None

    execution_trace: list[AgentExecutionTraceRead] = Field(
        default_factory=list
    )

    human_review_required: bool | None = None

    risk_rationale: str | None = None


class IncidentRead(BaseModel):

    id: int

    alert_id: int

    verdict: str

    risk_level: str

    summary: str

    recommendation: str

    evidence: list[str]

    ai_provider: str | None

    ai_model: str | None

    investigation_mode: str | None

    inference_status: str | None

    ai_analysis: AIAnalysis | None

    created_at: datetime

    investigation_id: str | None = None

    orchestration_engine: str | None = None

    graph_path: list[str] = Field(default_factory=list)

    cti: list[dict] = Field(default_factory=list)
    assessment: dict | None = None
    correlation: dict | None = None
    retrieval: dict | None = None

    execution_trace: list[AgentExecutionTraceRead] = Field(
        default_factory=list
    )

    human_review_required: bool | None = None

    risk_rationale: str | None = None
