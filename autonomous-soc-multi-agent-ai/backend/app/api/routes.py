import json

from fastapi import APIRouter, Depends, Header, HTTPException

from sqlalchemy import func, select

from sqlalchemy.orm import Session

from app.db.database import get_db

from app.models.alert import Alert

from app.models.incident import Incident

from app.schemas.alert import (
    AlertCreate,
    AlertRead,
    IncidentRead,
    InvestigationRead
)

from app.services.triage import (
    SLMTriageService
)

from app.services.agents import (
    Orchestrator
)

from app.services.ollama import (
    ollama_health
)
from app.core.config import settings


router = APIRouter()


triage = SLMTriageService()

orchestrator = Orchestrator()


def _create_alert(db: Session, source: str, raw_message: str) -> Alert:
    result = triage.classify(raw_message)
    alert = Alert(
        source=source,
        raw_message=raw_message,
        alert_type=result.alert_type,
        priority=result.priority,
        confidence=result.confidence,
        status="triaged",
        reason=result.reason,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def _investigate_alert(db: Session, alert: Alert) -> InvestigationRead:
    verdict, risk, summary, recommendation, evidence = orchestrator.investigate(
        alert.raw_message,
        alert.alert_type,
        alert.priority,
        source=alert.source,
        confidence=alert.confidence,
        triage_reason=alert.reason,
    )
    incident = Incident(
        alert_id=alert.id,
        verdict=verdict,
        risk_level=risk,
        summary=summary,
        recommendation=recommendation,
        evidence=json.dumps(evidence),
    )
    alert.status = "investigated"
    db.add(incident)
    db.commit()
    db.refresh(alert)
    return InvestigationRead(
        alert=alert,
        verdict=verdict,
        risk_level=risk,
        summary=summary,
        recommendation=recommendation,
        evidence=evidence,
    )


@router.get("/health")
def health():

    return {
        "status": "ok",
        "service": "autonomous-soc-backend"
    }


@router.get("/ai/status")
async def ai_status():

    return await ollama_health()


@router.post(
    "/alerts",
    response_model=AlertRead
)
def create_alert(
    payload: AlertCreate,
    db: Session = Depends(get_db)
):

    return _create_alert(db, payload.source, payload.raw_message)


@router.post("/integrations/wazuh/webhook")
def wazuh_webhook(
    payload: dict,
    db: Session = Depends(get_db),
    x_wazuh_token: str | None = Header(default=None),
):
    if not settings.wazuh_webhook_token:
        raise HTTPException(
            status_code=503,
            detail="Wazuh webhook is not configured",
        )
    if x_wazuh_token != settings.wazuh_webhook_token:
        raise HTTPException(status_code=401, detail="Invalid Wazuh webhook token")

    rule = payload.get("rule") or {}
    agent = payload.get("agent") or {}
    data = payload.get("data") or {}
    source = f"wazuh:{agent.get('name') or agent.get('id') or 'manager'}"
    raw_message = payload.get("full_log") or payload.get("decoder", {}).get("name")
    if not raw_message:
        raw_message = json.dumps(
            {
                "rule": rule,
                "data": data,
                "location": payload.get("location"),
            },
            separators=(",", ":"),
        )

    alert = _create_alert(db, source, str(raw_message))
    result = _investigate_alert(db, alert)
    return {
        "accepted": True,
        "alert_id": alert.id,
        "priority": alert.priority,
        "verdict": result.verdict,
        "investigation": result.model_dump(),
    }


@router.get(
    "/alerts",
    response_model=list[AlertRead]
)
def list_alerts(
    db: Session = Depends(get_db)
):

    return list(

        db.scalars(

            select(Alert)
            .order_by(Alert.id.desc())

        ).all()
    )


@router.post(
    "/alerts/{alert_id}/investigate",
    response_model=InvestigationRead
)
def investigate(
    alert_id: int,
    db: Session = Depends(get_db)
):

    alert = db.get(
        Alert,
        alert_id
    )


    if not alert:

        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )


    return _investigate_alert(db, alert)


@router.get(
    "/alerts/{alert_id}/investigation",
    response_model=IncidentRead,
)
def get_investigation(
    alert_id: int,
    db: Session = Depends(get_db),
):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    incident = db.scalar(
        select(Incident)
        .where(Incident.alert_id == alert_id)
        .order_by(Incident.id.desc())
    )
    if not incident:
        raise HTTPException(status_code=404, detail="Investigation not found")

    evidence = json.loads(incident.evidence)
    if not isinstance(evidence, list):
        evidence = []

    return IncidentRead(
        id=incident.id,
        alert_id=incident.alert_id,
        verdict=incident.verdict,
        risk_level=incident.risk_level,
        summary=incident.summary,
        recommendation=incident.recommendation,
        evidence=evidence,
        created_at=incident.created_at,
    )


@router.get(
    "/dashboard/stats"
)
def dashboard_stats(
    db: Session = Depends(get_db)
):

    total = db.scalar(
        select(func.count(Alert.id))
    ) or 0


    high = db.scalar(
        select(func.count(Alert.id))
        .where(Alert.priority == "HIGH")
    ) or 0


    critical = db.scalar(
        select(func.count(Alert.id))
        .where(Alert.priority == "CRITICAL")
    ) or 0


    medium = db.scalar(
        select(func.count(Alert.id))
        .where(Alert.priority == "MEDIUM")
    ) or 0


    investigated = db.scalar(
        select(func.count(Alert.id))
        .where(Alert.status == "investigated")
    ) or 0


    return {

        "total_alerts": total,

        "high": high,

        "critical": critical,

        "medium": medium,

        "investigated": investigated
    }

