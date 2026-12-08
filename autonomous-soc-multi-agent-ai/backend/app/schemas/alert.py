from datetime import datetime

from pydantic import BaseModel, ConfigDict


class AlertCreate(BaseModel):

    source: str = "manual"

    raw_message: str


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