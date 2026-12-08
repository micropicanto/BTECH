from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AlertCreate(BaseModel):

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

    id: int

    source: str

    raw_message: str

    alert_type: str

    priority: str

    confidence: float

    status: str

    reason: str

    created_at: datetime

    model_config = ConfigDict(
        from_attributes=True
    )


class InvestigationRead(BaseModel):

    alert: AlertRead

    verdict: str

    risk_level: str

    summary: str

    recommendation: str

    evidence: list[str]


class IncidentRead(BaseModel):

    id: int

    alert_id: int

    verdict: str

    risk_level: str

    summary: str

    recommendation: str

    evidence: list[str]

    created_at: datetime