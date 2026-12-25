import json
from typing import Literal
from pydantic import BaseModel, Field
from app.knowledge import retrieval as knowledge
import hashlib
import secrets
import time
from fastapi.security import APIKeyHeader
from sqlalchemy import Column, Integer, JSON
from app.db.database import Base
from app.services.inference import redact_sensitive_data


import logging

from fastapi import APIRouter, Depends, Header, HTTPException

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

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

from app.services.triage import triage_service

from app.services.agents import (
    Orchestrator
)

from app.services.inference import provider_configuration
from app.core.config import settings


from app.api import cti
from app.services import correlation
from app.services.cti import record
from app.services.assessment import assessment

class Receipt(Base):
    __tablename__ = "soc_wazuh_v1"
    alert_id = Column(Integer, primary_key=True)
    details = Column(JSON, nullable=False)
    lease_until = Column(Integer, default=0, nullable=False)


machine = APIKeyHeader(name="X-Wazuh-Token", auto_error=False)

public = APIRouter()
router = APIRouter()
router.include_router(cti.router)

logger = logging.getLogger(__name__)

orchestrator = Orchestrator()


def _create_alert(
    db: Session,
    source: str,
    raw_message: str,
    source_event_id: str | None = None,
    automatic_investigation: bool = False,
    metadata=None,
) -> Alert:
    if source_event_id:
        existing = db.scalar(
            select(Alert).where(
                Alert.source == source,
                Alert.source_event_id == source_event_id,
            )
        )
        if existing:
            return existing

    result = triage_service.classify(raw_message)
    alert = Alert(
        source=source,
        raw_message=raw_message,
        alert_type=result.alert_type,
        priority=result.priority,
        confidence=result.score,
        status="triaged",
        reason=result.reason,
        triage_classifier=result.classifier,
        triage_model_id=result.model_id,
        triage_model_revision=result.model_revision,
        triage_inference_mode=result.inference_mode,
        triage_inference_status=result.inference_status,
        triage_score=result.score,
        triage_candidates=[
            {"category": item.category, "score": item.score}
            for item in result.candidates
        ],
        triage_uncertain=result.uncertain,
        investigation_routed=result.investigation_routed,
        routing_reason=result.routing_reason,
        triage_latency_ms=result.latency_ms,
        rule_baseline_category=result.rule_baseline_category,
        rule_baseline_priority=result.rule_baseline_priority,
        rule_baseline_score=result.rule_baseline_score,
        rule_baseline_reason=result.rule_baseline_reason,
        source_event_id=source_event_id,
        auto_investigation_status=(
            "pending"
            if automatic_investigation and result.investigation_routed
            else "filtered"
            if automatic_investigation
            else "not_applicable"
        ),
    )
    db.add(alert)
    try:
        db.flush()
        db.add(correlation.describe(alert,metadata))
        if automatic_investigation:
            db.add(Receipt(alert_id=alert.id, details=metadata or {}))
        db.commit()
    except IntegrityError:
        db.rollback()
        if source_event_id:
            existing = db.scalar(
                select(Alert).where(
                    Alert.source == source,
                    Alert.source_event_id == source_event_id,
                )
            )
            if existing:
                return existing
        raise
    db.refresh(alert)
    return alert


def _investigate_alert(
    db: Session,
    alert: Alert,
    automatic: bool = False,
) -> InvestigationRead:
    result = orchestrator.investigate(
        alert.raw_message,
        alert.alert_type,
        alert.priority,
        source=alert.source,
        confidence=alert.confidence,
        triage_reason=alert.reason,
        triage_classifier=alert.triage_classifier or "regex",
        triage_score=alert.triage_score,
        triage_inference_mode=(
            alert.triage_inference_mode or "regex_baseline"
        ),
        triage_model_id=alert.triage_model_id or "regex-rule-baseline",
        triage_model_revision=alert.triage_model_revision or "rules-v1",
        triage_uncertain=alert.triage_uncertain is True,
        investigation_routed=alert.investigation_routed is not False,
        automatic=automatic,
        alert_id=alert.id,
    )
    incident = Incident(
        alert_id=alert.id,
        verdict=result.verdict,
        risk_level=result.risk_level,
        summary=result.summary,
        recommendation=result.recommendation,
        evidence=json.dumps(result.evidence),
        ai_provider=result.ai_provider,
        ai_model=result.ai_model,
        investigation_mode=result.investigation_mode,
        inference_status=result.inference_status,
        ai_analysis=(
            result.ai_analysis.model_dump_json()
            if result.ai_analysis
            else None
        ),
        investigation_id=result.investigation_id,
        orchestration_engine=result.orchestration_engine,
        graph_path=json.dumps(result.graph_path),
        retrieval_snapshot=json.dumps(result.retrieval),
        execution_trace=json.dumps(result.execution_trace),
        human_review_required=result.human_review_required,
        risk_rationale=result.risk_rationale,
    )
    alert.status = "investigated"
    if automatic:
        alert.auto_investigation_status = "completed"
    db.add(incident)
    db.flush()
    record(db, incident, result.cti)
    correlation.save(db,incident,result)
    db.commit()
    db.refresh(alert)
    return InvestigationRead(
        created_at=incident.created_at,
        alert=alert,
        verdict=result.verdict,
        risk_level=result.risk_level,
        summary=result.summary,
        recommendation=result.recommendation,
        evidence=result.evidence,
        ai_provider=result.ai_provider,
        ai_model=result.ai_model,
        investigation_mode=result.investigation_mode,
        inference_status=result.inference_status,
        ai_analysis=result.ai_analysis,
        investigation_id=result.investigation_id,
        orchestration_engine=result.orchestration_engine,
        graph_path=result.graph_path,
        assessment=assessment(alert.raw_message, result.ai_analysis.model_dump() if result.ai_analysis else None, result.recommendation),
        cti=result.cti,
        correlation=result.correlation,
        retrieval=result.retrieval,
        execution_trace=result.execution_trace,
        human_review_required=result.human_review_required,
        risk_rationale=result.risk_rationale,
    )


def snapshot(db, incident):
    stored = db.get(correlation.Snapshot, incident.investigation_id) if incident.investigation_id else None
    return correlation.present(db, stored.data) if stored else None


def _latest_investigation(
    db: Session,
    alert: Alert,
) -> InvestigationRead | None:
    incident = db.scalar(
        select(Incident)
        .where(Incident.alert_id == alert.id)
        .order_by(Incident.id.desc())
    )
    if not incident:
        return None
    try:
        evidence = json.loads(incident.evidence)
        ai_analysis = (
            json.loads(incident.ai_analysis)
            if incident.ai_analysis
            else None
        )
        graph_path = (
            json.loads(incident.graph_path)
            if incident.graph_path
            else []
        )
        execution_trace = (
            json.loads(incident.execution_trace)
            if incident.execution_trace
            else []
        )
    except (TypeError, json.JSONDecodeError):
        logger.error(
            "Stored investigation data is malformed (incident_id=%s)",
            incident.id,
        )
        raise HTTPException(
            status_code=500,
            detail="Stored investigation data is malformed",
        )
    if not isinstance(evidence, list):
        raise HTTPException(
            status_code=500,
            detail="Stored investigation evidence is malformed",
        )
    if not isinstance(graph_path, list) or not isinstance(execution_trace, list):
        raise HTTPException(
            status_code=500,
            detail="Stored investigation trace is malformed",
        )
    return InvestigationRead(
        created_at=incident.created_at,
        alert=alert,
        verdict=incident.verdict,
        risk_level=incident.risk_level,
        summary=incident.summary,
        recommendation=incident.recommendation,
        evidence=evidence,
        ai_provider=incident.ai_provider or "none",
        ai_model=incident.ai_model,
        investigation_mode=incident.investigation_mode or "rule_based",
        inference_status=incident.inference_status or "disabled",
        ai_analysis=ai_analysis,
        investigation_id=incident.investigation_id,
        orchestration_engine=incident.orchestration_engine,
        graph_path=graph_path,
        correlation=snapshot(db, incident),
        cti=cti.saved(db, incident.id),
        assessment=assessment(alert.raw_message,json.loads(incident.ai_analysis) if incident.ai_analysis else None,incident.recommendation),
        retrieval=json.loads(incident.retrieval_snapshot) if incident.retrieval_snapshot else None,
        execution_trace=execution_trace,
        human_review_required=incident.human_review_required,
        risk_rationale=incident.risk_rationale,
    )


@public.get("/health")
def health():

    return {
        "status": "ok",
        "service": "autonomous-soc-backend"
    }


@router.get("/slm/status")
def slm_status(db: Session = Depends(get_db)):
    status = triage_service.status()
    status["persisted_success"] = db.scalar(
        select(Alert.id).where(
            Alert.triage_classifier == "slm",
            Alert.triage_model_id == status["model_id"],
            Alert.triage_model_revision == status["model_revision"],
            Alert.triage_inference_mode == "cpu_onnx",
            Alert.triage_inference_status == "success",
        ).limit(1)
    ) is not None
    return status


def has_persisted_graph(db):
    statement = select(Incident.execution_trace).where(
        Incident.orchestration_engine == "langgraph",
        Incident.investigation_id.is_not(None),
        Incident.execution_trace.contains('"node_name"'),
    ).order_by(Incident.id.desc())
    for raw in db.scalars(statement.execution_options(yield_per=10)):
        try:
            trace = json.loads(raw)
            if isinstance(trace, list) and any(
                isinstance(node, dict) and node.get("node_name") and node.get("status") == "completed"
                for node in trace
            ):
                return True
        except (TypeError, ValueError):
            continue
    return False


@router.get("/ai/status")
def ai_status(db: Session = Depends(get_db)):
    configuration = provider_configuration()
    latest = db.scalar(
        select(Incident)
        .order_by(Incident.id.desc())
    )
    return {
        **configuration,
        "wazuh": delivery_status(db),
        "persisted_correlation": db.scalar(select(correlation.Snapshot.investigation_id).where(correlation.Snapshot.data["status"].as_string().in_(["strong","weak","insufficient"])).limit(1)) is not None,
        "persisted_langgraph": has_persisted_graph(db),
        "last_inference_status": (
            latest.inference_status
            if latest and latest.inference_status
            else "not_run"
        ),
        "last_inference_provider": (
            latest.ai_provider
            if latest and latest.inference_status
            else None
        ),
        "last_inference_model": (
            latest.ai_model
            if latest and latest.inference_status
            else None
        ),
        "last_investigation_mode": (
            latest.investigation_mode
            if latest and latest.investigation_mode
            else None
        ),
        "last_inference_at": (
            latest.created_at
            if latest and latest.inference_status
            else None
        ),
    }


@router.post(
    "/alerts",
    response_model=AlertRead
)
def create_alert(
    payload: AlertCreate,
    db: Session = Depends(get_db)
):

    return _create_alert(db, payload.source, payload.raw_message)


def delivery_status(db):
    if not settings.wazuh_webhook_token:
        return "unavailable"
    row = db.execute(select(Alert, Receipt).join(Receipt, Receipt.alert_id == Alert.id)
                     .order_by(Alert.id.desc()).limit(1)).first()
    if not row:
        return "configured"
    alert, receipt = row
    state = alert.auto_investigation_status
    if state == "failed" or (state == "in_progress" and receipt.lease_until < time.time()):
        return "failed"
    if (not receipt.details.get("contract") and state == "completed"
            and alert.triage_inference_status == "success" and db.scalar(
                select(Incident.id).where(Incident.alert_id == alert.id,
                                          Incident.orchestration_engine == "langgraph").limit(1))):
        return "verified"
    return "received"


@public.post("/integrations/wazuh/webhook", tags=["Wazuh Integration"])
def wazuh_webhook(
    payload: dict,
    db: Session = Depends(get_db),
    x_wazuh_token: str | None = Depends(machine),
    x_soc_contract_test: str | None = Header(default=None),
    x_soc_sender: str | None = Header(default=None),
):
    if not settings.wazuh_webhook_token:
        raise HTTPException(
            status_code=503,
            detail="Wazuh webhook is not configured",
        )
    if not secrets.compare_digest((x_wazuh_token or "").encode(), settings.wazuh_webhook_token.encode()):
        raise HTTPException(status_code=401, detail="Invalid Wazuh webhook token")

    def fields(obj):
        return obj if isinstance(obj, dict) else {}

    rule, agent, data = (fields(payload.get(k)) for k in ("rule","agent","data"))
    system = fields(fields(data.get("win")).get("system"))
    host = system.get("computer") or data.get("hostname") or agent.get("name")
    source = f"wazuh:{agent.get('name') or agent.get('id') or 'manager'}"[:100]
    raw_message = payload.get("full_log") or rule.get("description") or fields(payload.get("decoder")).get("name")
    if not isinstance(raw_message, str) or not raw_message.strip():
        raise HTTPException(422, "Missing log evidence")
    raw_message = redact_sensitive_data(raw_message[:10000])[:10000]
    if len(raw_message.strip()) < 3:
        raise HTTPException(422, "Insufficient log evidence")
    event_id = str(payload.get("id") or payload.get("event_id") or "").strip()
    if len(event_id) > 128:
        raise HTTPException(422, "Invalid event identifier")
    source_event_id = event_id or hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    metadata = {"timestamp":payload.get("timestamp"), "host":host, "agent_id":agent.get("id"),
                "agent_name":agent.get("name"), "rule_id":rule.get("id"), "level":rule.get("level"),
                "account":data.get("dstuser") or data.get("srcuser"),
                "source":data.get("srcip"), "destination":data.get("dstip"),
                "contract":bool(x_soc_contract_test or x_soc_sender != "wazuh-integrator" or not (event_id and rule.get("id") and agent and payload.get("timestamp")))}
    if any(v is not None and (not isinstance(v,(str,int)) or len(str(v)) > 255) for v in metadata.values()):
        raise HTTPException(422, "Invalid event fields")
    alert = _create_alert(
        db,
        source,
        str(raw_message),
        source_event_id=source_event_id,
        automatic_investigation=True,
        metadata=metadata,
    )
    investigation = None
    if alert.investigation_routed is not False:
        # Serialize retries. A dead worker cannot outlive the 60-second function limit.
        receipt = db.scalar(select(Receipt).where(Receipt.alert_id == alert.id).with_for_update())
        db.refresh(alert)
        claimed = db.execute(
            update(Alert).where(Alert.id == alert.id,
                Alert.auto_investigation_status.in_(["pending","failed","in_progress"]),
                receipt is not None and receipt.lease_until <= time.time())
            .values(auto_investigation_status="in_progress")
        )
        if claimed.rowcount and receipt:
            receipt.lease_until = int(time.time()) + 75
        db.commit()
        db.refresh(alert)
        if claimed.rowcount == 1:
            try:
                investigation = _investigate_alert(db, alert, automatic=True)
            except Exception as error:
                db.rollback()
                failed_alert = db.get(Alert, alert.id)
                if failed_alert:
                    failed_alert.auto_investigation_status = "failed"
                    receipt.lease_until = 0
                    db.commit()
                    db.refresh(failed_alert)
                    alert = failed_alert
                logger.error(
                    "Wazuh alert stored but automatic investigation failed "
                    "(alert_id=%s, error_type=%s)",
                    alert.id,
                    type(error).__name__,
                )
        else:
            investigation = _latest_investigation(db, alert)
    else:
        alert.auto_investigation_status = "filtered"
        db.commit()

    return {
        "accepted": True,
        "alert_id": alert.id,
        "priority": alert.priority,
        "investigation_routed": bool(alert.investigation_routed),
        "investigation_status": alert.auto_investigation_status,
        "message": (
            "Alert stored; manual investigation remains available."
            if not alert.investigation_routed
            else "Alert stored; automatic investigation did not complete. "
            "Manual investigation remains available."
            if alert.auto_investigation_status == "failed"
            else None
        ),
        "verdict": investigation.verdict if investigation else None,
        "investigation": (
            investigation.model_dump() if investigation else None
        ),
    }


@router.get(
    "/alerts",
    response_model=list[AlertRead]
)
def list_alerts(
    db: Session = Depends(get_db)
):
    latest_incidents = (
        select(
            Incident.alert_id.label("alert_id"),
            func.max(Incident.id).label("incident_id"),
        )
        .group_by(Incident.alert_id)
        .subquery()
    )
    rows = db.execute(
        select(Alert, Incident, correlation.Member.case_id, Receipt.details)
        .outerjoin(Receipt, Receipt.alert_id == Alert.id)
        .outerjoin(correlation.Member, Alert.id == correlation.Member.alert_id)
        .outerjoin(latest_incidents, Alert.id == latest_incidents.c.alert_id)
        .outerjoin(Incident, Incident.id == latest_incidents.c.incident_id)
        .order_by(Alert.id.desc())
    ).all()
    alerts = []
    for alert, incident, case_id, details in rows:
        payload = AlertRead.model_validate(alert).model_dump()
        payload.update(
            case_id=case_id, wazuh=details,
            latest_risk_level=incident.risk_level if incident else None,
            latest_verdict=incident.verdict if incident else None,
            latest_investigation_id=(
                incident.investigation_id if incident else None
            ),
            latest_human_review_required=(
                incident.human_review_required if incident else None
            ),
        )
        alerts.append(AlertRead.model_validate(payload))
    return alerts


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
    investigation_id: str | None = None,
):
    """Read the specified run for this alert, or its latest saved run when omitted."""
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    query = select(Incident).where(Incident.alert_id == alert_id)
    if investigation_id is not None:
        query = query.where(Incident.investigation_id == investigation_id)
    incident = db.scalar(query.order_by(Incident.id.desc()).limit(1))
    if not incident:
        raise HTTPException(status_code=404, detail="Investigation not found")

    evidence = json.loads(incident.evidence)
    if not isinstance(evidence, list):
        raise HTTPException(
            status_code=500,
            detail="Stored investigation evidence is malformed",
        )
    try:
        graph_path = json.loads(incident.graph_path) if incident.graph_path else []
        execution_trace = (
            json.loads(incident.execution_trace)
            if incident.execution_trace
            else []
        )
    except (TypeError, json.JSONDecodeError):
        raise HTTPException(
            status_code=500,
            detail="Stored investigation trace is malformed",
        ) from None
    if not isinstance(graph_path, list) or not isinstance(execution_trace, list):
        raise HTTPException(
            status_code=500,
            detail="Stored investigation trace is malformed",
        )

    view = snapshot(db, incident)
    evidence = [correlation.display_risk(item, view) for item in evidence]
    return IncidentRead(
        id=incident.id,
        alert_id=incident.alert_id,
        verdict=incident.verdict,
        risk_level=incident.risk_level,
        summary=incident.summary,
        recommendation=incident.recommendation,
        evidence=evidence,
        ai_provider=incident.ai_provider,
        ai_model=incident.ai_model,
        investigation_mode=incident.investigation_mode,
        inference_status=incident.inference_status,
        ai_analysis=(
            json.loads(incident.ai_analysis)
            if incident.ai_analysis
            else None
        ),
        created_at=incident.created_at,
        investigation_id=incident.investigation_id,
        orchestration_engine=incident.orchestration_engine,
        graph_path=graph_path,
        correlation=view,
        cti=cti.saved(db, incident.id),
        assessment=assessment(alert.raw_message,json.loads(incident.ai_analysis) if incident.ai_analysis else None,incident.recommendation),
        retrieval=json.loads(incident.retrieval_snapshot) if incident.retrieval_snapshot else None,
        execution_trace=execution_trace,
        human_review_required=incident.human_review_required,
        risk_rationale=correlation.display_risk(incident.risk_rationale, view),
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
    latest_incidents = (
        select(
            Incident.alert_id.label("alert_id"),
            func.max(Incident.id).label("incident_id"),
        )
        .group_by(Incident.alert_id)
        .subquery()
    )
    alerts_requiring_review = db.scalar(
        select(func.count(Alert.id))
        .join(latest_incidents, Alert.id == latest_incidents.c.alert_id)
        .join(Incident, Incident.id == latest_incidents.c.incident_id)
        .where(Incident.human_review_required.is_(True))
    ) or 0


    return {

        "total_alerts": total,

        "high": high,

        "critical": critical,

        "medium": medium,

        "investigated": investigated,

        "alerts_requiring_review": alerts_requiring_review,
    }


class KnowledgeSearch(BaseModel):
    query: str = Field(min_length=1, max_length=2048, pattern=r"\S")
    k: int = Field(default=3, ge=1, le=5)
    source: Literal["MITRE","CISA","NIST","Project"] | None = None


@router.get("/knowledge")
def knowledge_status(db: Session = Depends(get_db)):
    status = knowledge.status()
    status["persisted_retrieval"] = False
    if status["available"]:
        revision, corpus = knowledge.corpus()
        snapshots = select(Incident.retrieval_snapshot).where(
            Incident.retrieval_snapshot.contains(revision)
        ).order_by(Incident.id.desc())
        for raw in db.scalars(snapshots.execution_options(yield_per=10)):
            try:
                saved = json.loads(raw)
            except (ValueError, TypeError):
                continue
            if (isinstance(saved, dict) and saved.get("backend") == status["backend"]
                    and saved.get("corpus_revision") == revision and saved.get("status") == "success"
                    and isinstance(saved.get("passages"), list) and any(
                        isinstance(p, dict) and isinstance(p.get("id"), str) and p["id"] in corpus
                        and p.get("content_hash") == corpus[p["id"]]["content_hash"]
                        for p in saved["passages"])):
                status["persisted_retrieval"] = True
                break
    return status


@router.post("/knowledge/search")
def knowledge_search(payload: KnowledgeSearch):
    return knowledge.search(payload.query, payload.k, payload.source)


@router.get("/incidents")
def cases(offset: int = 0, case_id: str = "", db: Session = Depends(get_db)):
    query = select(correlation.Case)
    if case_id:
        query = query.where(correlation.Case.id==case_id)
    rows = db.scalars(query.order_by(correlation.Case.updated.desc(),
        correlation.Case.id).offset(max(0,offset)).limit(21)).all()
    return {"more":len(rows)>20,"items":[dict(id=row.id,status=row.status,severity=row.severity,
            updated=row.updated,**correlation.present(db,row.evidence)) for row in rows[:20]]}


@router.get("/alerts/{alert_id}/correlation")
def event_review(alert_id: int, db: Session = Depends(get_db)):
    if not db.get(Alert,alert_id):
        raise HTTPException(status_code=404,detail="Alert not found")
    return correlation.present(db,correlation.correlate(db,alert_id))
