from datetime import datetime, timezone
from types import SimpleNamespace

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.db.database import Base
from app.models.alert import Alert
from app.models.incident import Incident
from app.services.correlation import Case, Snapshot, correlate, describe, save


def test_sequence_and_repeated_grouping():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        for index,stage in enumerate(["failed login","successful login","privilege escalation","suspicious file transfer",
                                     "successful login","successful login","failed login","successful login","successful login"]):
            timestamp = "" if index==7 else f"2026-01-05T10:0{0 if index==6 else index}:00Z"
            if index==8:
                timestamp = "2026-01-05T17:00:00Z"
            host = "other" if index in (4,5) else "lab"
            user = "other" if index==5 else "alex"
            raw = f"{timestamp} host={host} user={user} src=192.0.2.1 {stage}"
            alert = Alert(raw_message=raw,source="synthetic",created_at=datetime.now(timezone.utc))
            db.add(alert)
            db.flush()
            db.add(describe(alert))
        db.flush()
        for key in (1,4):
            data = correlate(db,key)
            assert [row["alert_id"] for row in data["timeline"]]==[1,2,3,4]
            result = SimpleNamespace(correlation=data,risk_level="HIGH",risk_rationale="Review",summary="Fixture",
                                     ai_analysis=None,recommendation="Check logs")
            save(db,SimpleNamespace(id=key,alert_id=key,investigation_id=str(key)),result)
            db.flush()
        assert len(db.scalars(select(Case)).all())==1
        assert db.get(Snapshot,"4").data["case_id"]==db.get(Snapshot,"1").data["case_id"]
        for key in (5,6,7,8,9):
            assert correlate(db,key)["status"]!="strong"
