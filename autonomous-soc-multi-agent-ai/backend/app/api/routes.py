from datetime import timezone
import json

from fastapi import APIRouter, Depends, Header, HTTPException

from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError

from sqlalchemy.orm import Session
from pydantic import BaseModel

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


class LocalDataImport(BaseModel):
    alerts: list[AlertRead]
    incidents: list[IncidentRead]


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


@router.post("/admin/local-data-import")
def import_local_data(
    payload: LocalDataImport,
    db: Session = Depends(get_db),
):
    excluded_sources = {"api-test", "validation-test", "live-verification"}
    if not payload.alerts or len(payload.alerts) > 100:
        raise HTTPException(status_code=422, detail="Invalid alert batch size")
    if len(payload.incidents) > 500:
        raise HTTPException(status_code=422, detail="Invalid investigation batch size")
    if any(alert.source in excluded_sources for alert in payload.alerts):
        raise HTTPException(status_code=422, detail="Test alerts cannot be imported")

    source_alert_ids = {alert.id for alert in payload.alerts}
    if any(incident.alert_id not in source_alert_ids for incident in payload.incidents):
        raise HTTPException(status_code=422, detail="Investigation references an unknown alert")

    def timestamp_key(value):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    alert_key = lambda source, raw_message, created_at: (
        source,
        raw_message,
        timestamp_key(created_at),
    )
    existing_alerts = db.scalars(select(Alert)).all()
    alerts_by_key = {
        alert_key(alert.source, alert.raw_message, alert.created_at): alert
        for alert in existing_alerts
    }

    local_alerts: dict[int, Alert] = {}
    alerts_imported = 0
    incidents_imported = 0

    try:
        for item in payload.alerts:
            key = alert_key(item.source, item.raw_message, item.created_at)
            alert = alerts_by_key.get(key)
            if alert is None:
                alert = Alert(
                    source=item.source,
                    raw_message=item.raw_message,
                    alert_type=item.alert_type,
                    priority=item.priority,
                    confidence=item.confidence,
                    status=item.status,
                    reason=item.reason,
                    created_at=item.created_at,
                )
                db.add(alert)
                alerts_by_key[key] = alert
                alerts_imported += 1
            local_alerts[item.id] = alert

        db.flush()
        alert_id_map = {
            local_id: alert.id
            for local_id, alert in local_alerts.items()
        }

        target_alert_ids = set(alert_id_map.values())
        existing_incidents = db.scalars(
            select(Incident).where(Incident.alert_id.in_(target_alert_ids))
        ).all()

        def incident_key(
            alert_id,
            verdict,
            risk_level,
            summary,
            recommendation,
            evidence,
            created_at,
        ):
            return (
                alert_id,
                verdict,
                risk_level,
                summary,
                recommendation,
                evidence,
                timestamp_key(created_at),
            )

        incidents_by_key = {
            incident_key(
                incident.alert_id,
                incident.verdict,
                incident.risk_level,
                incident.summary,
                incident.recommendation,
                incident.evidence,
                incident.created_at,
            )
            for incident in existing_incidents
        }

        for item in payload.incidents:
            target_alert_id = alert_id_map[item.alert_id]
            evidence = json.dumps(item.evidence, separators=(",", ":"))
            key = incident_key(
                target_alert_id,
                item.verdict,
                item.risk_level,
                item.summary,
                item.recommendation,
                evidence,
                item.created_at,
            )
            if key not in incidents_by_key:
                db.add(
                    Incident(
                        alert_id=target_alert_id,
                        verdict=item.verdict,
                        risk_level=item.risk_level,
                        summary=item.summary,
                        recommendation=item.recommendation,
                        evidence=evidence,
                        created_at=item.created_at,
                    )
                )
                incidents_by_key.add(key)
                incidents_imported += 1

        db.commit()
    except SQLAlchemyError:
        db.rollback()
        raise

    return {
        "alerts_imported": alerts_imported,
        "investigations_imported": incidents_imported,
        "alert_id_map": alert_id_map,
    }