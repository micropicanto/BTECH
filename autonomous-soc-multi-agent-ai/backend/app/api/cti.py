from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.services.cti import Observation, integrations

router = APIRouter()


@router.get("/cti/status")
def status(db: Session = Depends(get_db)):
    return {"providers":integrations(db)}


@router.get("/cti")
def observations(q: str = Query("",max_length=255), provider: str = "", status: str = "",
                 offset: int = Query(0,ge=0), db: Session = Depends(get_db)):
    stmt = select(Observation)
    if q:
        stmt = stmt.where(Observation.indicator.icontains(q,autoescape=True))
    if provider:
        stmt = stmt.where(Observation.provider==provider)
    if status:
        stmt = stmt.where(Observation.status==status)
    records = db.scalars(stmt.order_by(Observation.id.desc()).offset(offset).limit(51)).all()
    return {"more":len(records)>50,"rows":[dict(r.result,id=r.id,alert_id=r.alert_id,
            incident_id=r.incident_id) for r in records[:50]]}


def saved(db, incident_id):
    return list(db.scalars(select(Observation.result).where(Observation.incident_id==incident_id)
                           .order_by(Observation.id)))
