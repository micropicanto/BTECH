"""Bounded event-time correlation. Only strong, directly supported matches join cases."""
import hashlib
import os
import re
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import Column, Float, ForeignKey, Integer, JSON, String, select, text

from app.db import database
from app.db.database import Base
from app.models.alert import Alert
from app.services.indicators import extract


class Event(Base):
    __tablename__ = "soc_events_v1"
    alert_id = Column(Integer, ForeignKey("alerts.id"), primary_key=True)
    occurred = Column(Float, index=True)
    facts = Column(JSON, nullable=False)


class Case(Base):
    __tablename__ = "soc_cases_v1"
    id = Column(String, primary_key=True)
    updated = Column(Float, nullable=False, index=True)
    severity = Column(String, nullable=False)
    status = Column(String, nullable=False)
    evidence = Column(JSON, nullable=False)


class Member(Base):
    __tablename__ = "soc_members_v1"
    alert_id = Column(Integer, ForeignKey("alerts.id"), primary_key=True)
    case_id = Column(String, ForeignKey("soc_cases_v1.id"), index=True)


class Snapshot(Base):
    __tablename__ = "soc_correlation_v1"
    investigation_id = Column(String(64), primary_key=True)
    data = Column(JSON, nullable=False)


STAGES = {
    "Failed login": r"failed (?:ssh |password |user )?(?:login|logon|authentication)|authentication failure|login failed|failed password",
    "Successful login": r"successful (?:ssh )?(?:login|logon)|(?:login|logon) (?:success|succeeded)|accepted password",
    "Privilege change": r"privilege escalation|added to (?:administrators|sudoers)|elevated privileges|granted admin",
    "File transfer": r"file transfer|exfiltrat|outbound transfer|uploaded files",
    "Execution": r"malware|powershell|process execution|ransomware",
}
FIELDS = {"host":"host|hostname|endpoint|computer|agent_name|workstation",
          "account":"user|username|account|account_id|srcuser|dstuser|uid",
          "source":"src|srcip|src_ip|source_ip|from",
          "destination":"dst|dstip|dst_ip|destination_ip|to"}
TIME = re.compile(r"\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)\b")


def utc(dt):
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()


def describe(alert, metadata=None):
    metadata = metadata or {}
    message = alert.raw_message
    match = TIME.search(message)
    raw = metadata.get("timestamp") or (match.group() if match else "")
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z","+00:00"))
        occurred = dt.timestamp() if dt.tzinfo else None
    except (ValueError, OverflowError, OSError):
        occurred = None
    entities = {}
    for key, pattern in FIELDS.items():
        match = re.search(rf'(?i)\b(?:{pattern})\b["\s]*[:=]?\s*["\x27]?([\w.\\:@-]{{1,128}})',message)
        value = metadata.get(key) or (match.group(1) if match else "")
        value = str(value).strip().rstrip(".").lower()
        if value and value not in {"unknown","none","null","localhost","n/a","-","was","is"}:
            if key in ("source","destination"):
                import ipaddress
                try:
                    value = str(ipaddress.ip_address(value))
                except ValueError:
                    continue
            entities[key] = value
    if "host" not in entities:
        named = re.search(r"(?i)\b(?:on|from|against|to)\s+(?:the\s+)?(?:server\s+)?([a-z0-9]+(?:-[a-z0-9]+)+(?:\.[a-z0-9-]+)*)\b",message)
        if named and re.search(r"(?i)(?:server|srv|host|node|workstation|desktop|laptop|endpoint|vm|pc)",named[1]):
            entities["host"] = named[1].lower()
    for kind,value,_ in extract(message):
        if kind in ("IPv4","IPv6","SHA256","SHA1","MD5","domain"):
            entities.setdefault(kind,value)
    stage = next((name for name,pattern in STAGES.items() if re.search(pattern,message,re.I)),None)
    fingerprint = hashlib.sha256((alert.source+" "+str(occurred)+" "+" ".join(message.split())).encode()).hexdigest()
    return Event(alert_id=alert.id, occurred=occurred, facts=dict(alert_id=alert.id,
        occurred_at=utc(dt) if occurred is not None else None, ingested_at=utc(alert.created_at),
        wazuh=metadata or None, stage=stage, category=alert.alert_type, entities=entities, fingerprint=fingerprint))


def compare(left,right):
    a,b = left.facts,right.facts
    if a["fingerprint"]==b["fingerprint"]:
        return "duplicate", []
    shared = sorted(k for k,v in a["entities"].items() if b["entities"].get(k)==v)
    if not shared:
        return "insufficient", []
    if left.occurred is None or right.occurred is None:
        return "weak", shared
    conflict = any(k in a["entities"] and k in b["entities"] and a["entities"][k]!=b["entities"][k]
                   for k in ("host","account"))
    first,last = (a,b) if left.occurred<=right.occurred else (b,a)
    sequence = list(STAGES)[:4]
    compatible = (first["stage"] in sequence and last["stage"] in sequence
                  and sequence.index(first["stage"])<=sequence.index(last["stage"]))
    same_file = bool(set(shared)&{"SHA256","MD5","SHA1"})
    if not conflict and (("host" in shared and "account" in shared and compatible)
                         or (same_file and "host" in shared and a["stage"] and b["stage"])):
        return "strong",shared
    return "weak",shared


def correlate(db,alert_id):
    anchor = db.get(Event,alert_id)
    if anchor is None:
        anchor = describe(db.get(Alert,alert_id))
    minutes = max(1,min(1440,int(os.getenv("SOC_CORRELATION_MINUTES","60"))))
    query = select(Event)
    if anchor.occurred is not None:
        query = query.where(Event.occurred.between(anchor.occurred-minutes*60,anchor.occurred+minutes*60))
    else:
        query = query.where(Event.alert_id<=alert_id).order_by(Event.alert_id.desc())
    records = db.scalars(query.order_by(Event.occurred.desc(),Event.alert_id.desc()).limit(201)).all()
    # Legacy rows predate event indexing. Bound fallback reads by primary key.
    legacy = db.scalars(select(Alert).outerjoin(Event,Alert.id==Event.alert_id)
                        .where(Alert.id<=alert_id,Alert.id>max(0,alert_id-100),Event.alert_id.is_(None))
                        .order_by(Alert.id.desc()).limit(100)).all()
    for alert in legacy:
        candidate = describe(alert)
        if (anchor.occurred is None or candidate.occurred is None
                or abs(anchor.occurred-candidate.occurred)<=minutes*60):
            records.append(candidate)
    duplicate = next((r for r in records if r.alert_id<alert_id and
                      r.facts["fingerprint"]==anchor.facts["fingerprint"]),None)
    if duplicate:
        return dict(status="insufficient",timeline=[],excluded=[],anchor=alert_id,
                    reason=f"Duplicate of alert #{duplicate.alert_id}. Excluded from grouping.")
    timeline = [anchor.facts]
    excluded = []
    seen = {anchor.facts["fingerprint"]}
    for item in sorted(records[:200],key=lambda row:row.alert_id):
        if item.alert_id==alert_id:
            continue
        level,shared = compare(anchor,item)
        if item.facts["fingerprint"] in seen:
            level = "duplicate"
        seen.add(item.facts["fingerprint"])
        if level=="strong":
            timeline.append(dict(item.facts,shared=shared))
        elif shared or level=="duplicate":
            excluded.append(dict(alert_id=item.alert_id,strength=level,shared=shared))
    timeline.sort(key=lambda x:(x["occurred_at"] or "",x["alert_id"]))
    timeline = [{k:v for k,v in row.items() if k!="fingerprint"} for row in timeline]
    return dict(status="strong" if len(timeline)>1 else "weak" if any(x["strength"]=="weak" for x in excluded)
                else "insufficient",timeline=timeline,excluded=excluded[:20],minutes=minutes,
                truncated=len(records)>200, anchor=alert_id,
                reason="Matching host and account with compatible activity, or matching host and file hash. Association requires review."
                if len(timeline)>1 else "Insufficient matching entities, compatible activity or reliable event times.")


def analyze(alert_id):
    if not alert_id:
        return {"status":"unavailable","timeline":[],"reason":"No stored alert identifier."}
    with database.SessionLocal() as db:
        return correlate(db,alert_id)


def save(db,incident,result):
    data = result.correlation
    if data.get("status")=="strong":
        ids = [e["alert_id"] for e in data["timeline"]]
        if db.bind.dialect.name=="postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(61001)"))
        members = {m.alert_id:m.case_id for m in db.scalars(select(Member).where(Member.alert_id.in_(ids)))}
        existing = set(members.values())
        if len(existing)>1:
            data["group_note"]="Conflicting existing cases require manual review."
        else:
            case = db.get(Case,next(iter(existing))) if existing else Case(id=str(uuid4()),status="Needs review")
            old = case.evidence or {}
            timeline = {e["alert_id"]:e for e in old.get("timeline",[])}
            timeline.update({e["alert_id"]:e for e in data["timeline"]})
            levels = ["LOW","MEDIUM","HIGH","CRITICAL"]
            case.severity = max(case.severity or "LOW",result.risk_level,key=levels.index)
            case.updated = datetime.now(timezone.utc).timestamp()
            findings = dict(old.get("findings",{}))
            findings[str(incident.alert_id)] = dict(risk=result.risk_rationale,recommendation=result.recommendation,
                summary=result.ai_analysis.summary if result.ai_analysis else result.summary,investigation=incident.id)
            case.evidence = dict(reason=data["reason"],findings=findings,
                timeline=sorted(timeline.values(),key=lambda e:e["occurred_at"]))
            db.add(case)
            db.flush()
            for key in ids:
                if key not in members:
                    db.add(Member(alert_id=key,case_id=case.id))
            data["case_id"]=case.id
    db.add(Snapshot(investigation_id=incident.investigation_id,data=data))


def display_risk(value, snapshot):
    """Hide alphabetical Phase 6 stage lists in prose. Preserve the original record."""
    if not value or not snapshot:
        return value
    return re.sub(r"Possible sequence across matching entities: [^.→]+, [^.→]+\.",
                  "Related activity across matching entities. See the timestamped timeline.",value)


def present(db, data):
    """Enrich legacy displays without changing case membership or stored evidence."""
    rows = data.get("timeline", [])
    missing = [e["alert_id"] for e in rows if not e["entities"].get("host")]
    inferred = {}
    if missing:
        for alert in db.scalars(select(Alert).where(Alert.id.in_(missing))):
            name = describe(alert).facts["entities"].get("host")
            if name:
                inferred[alert.id] = name
    if "findings" in data:
        data = dict(data, findings={key:dict(item, risk=display_risk(item.get("risk"), data))
                                   for key,item in data["findings"].items()})
    return dict(data, timeline=[
        dict(e, entities=dict(e["entities"], host=inferred[e["alert_id"]]), host_inferred=True)
        if e["alert_id"] in inferred else e for e in rows])
