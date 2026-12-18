"""Read-only provider adapters, shared request reservations and investigation observations."""
import base64
import hashlib
import os
import time
from datetime import datetime, timezone
from threading import Lock

import httpx
from sqlalchemy import Column, Float, ForeignKey, Integer, JSON, String, select, text
from sqlalchemy.orm import Session

from app.db.database import Base, engine
from app.services.indicators import extract

KEYS = {"AbuseIPDB":"ABUSEIPDB_API_KEY","VirusTotal":"VIRUSTOTAL_API_KEY"}
VERIFIED = {"reported","no_detections","unknown"}
LOCK = Lock()


class Cache(Base):
    __tablename__ = "cti_cache_v1"
    provider = Column(String, primary_key=True)
    indicator = Column(String, primary_key=True)
    identity = Column(String, nullable=False)
    expires = Column(Float, nullable=False)
    result = Column(JSON, nullable=False)


class Budget(Base):
    __tablename__ = "cti_budget_v1"
    provider = Column(String, primary_key=True)
    requests = Column(JSON, nullable=False)
    cooldown = Column(Float, nullable=False, default=0)


class Observation(Base):
    __tablename__ = "cti_observations_v1"
    id = Column(Integer, primary_key=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), nullable=False, index=True)
    indicator = Column(String, nullable=False)
    kind = Column(String, nullable=False)
    provider = Column(String, nullable=False, index=True)
    status = Column(String, nullable=False)
    result = Column(JSON, nullable=False)
    identity = Column(String)


def secret(provider):
    return os.getenv(KEYS[provider],"").strip()


def identity(key):
    return hashlib.sha256(key.encode()).hexdigest() if key else None


def bounded(name, default, maximum):
    try:
        return max(1,min(int(os.getenv(name,default)),maximum))
    except ValueError:
        return default


def stamp():
    return datetime.now(timezone.utc).isoformat()


def read_provider(provider, kind, value, key):
    if provider == "AbuseIPDB":
        response = httpx.get("https://api.abuseipdb.com/api/v2/check",
            headers={"Key":key,"Accept":"application/json"}, params={"ipAddress":value,"maxAgeInDays":90},
            timeout=2.5, follow_redirects=False)
    else:
        collection = {"IPv4":"ip_addresses","IPv6":"ip_addresses","domain":"domains","URL":"urls"}.get(kind,"files")
        target = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=") if kind=="URL" else value
        response = httpx.get(f"https://www.virustotal.com/api/v3/{collection}/{target}",
                             headers={"x-apikey":key},timeout=2.5,follow_redirects=False)
    if response.status_code == 429:
        return "rate_limited","Provider quota reached"
    if response.status_code in (401,403):
        return "unavailable","Provider denied access"
    if provider=="VirusTotal" and response.status_code==404 and response.json().get("error",{}).get("code")=="NotFoundError":
        return "unknown","Provider has no record"
    response.raise_for_status()
    data = response.json()["data"]
    if provider=="AbuseIPDB":
        score, reports = data["abuseConfidenceScore"], data["totalReports"]
        if data["ipAddress"] != value or type(score)!=int or not 0<=score<=100 or type(reports)!=int or reports<0:
            raise ValueError("Invalid response")
        return ("reported" if reports or score else "no_detections",
                f"Abuse confidence {score}/100; {reports} reports in 90 days")
    stats = data["attributes"]["last_analysis_stats"]
    if not isinstance(stats,dict) or any(type(n)!=int or n<0 for n in stats.values()):
        raise ValueError("Invalid analysis statistics")
    malicious,suspicious = stats["malicious"],stats["suspicious"]
    assessed = malicious+suspicious+stats.get("harmless",0)+stats.get("undetected",0)
    if not assessed:
        return "unknown","No completed reputation assessments"
    return ("reported" if malicious+suspicious else "no_detections",
            f"{malicious} malicious and {suspicious} suspicious verdicts across {assessed} completed checks")


def reserve(db, provider, value, fingerprint, now):
    if db.bind.dialect.name=="postgresql":
        db.execute(text("SET LOCAL lock_timeout = '2s'"))
        db.execute(text("SELECT pg_advisory_xact_lock(:id)"),{"id":51001 if provider=="AbuseIPDB" else 51002})
    cached = db.get(Cache,(provider,value))
    if cached and cached.identity==fingerprint and cached.expires>now:
        return dict(cached.result,cached=True), None
    budget = db.get(Budget,provider)
    if not budget:
        budget = Budget(provider=provider,requests=[],cooldown=0)
        db.add(budget)
    recent = [t for t in budget.requests if t>now-86400]
    daily = 500 if provider=="VirusTotal" else 1000
    if (budget.cooldown>now or len(recent)>=bounded("CTI_DAILY_LIMIT",daily,daily)
            or (provider=="VirusTotal" and sum(t>now-61 for t in recent)>=4)):
        return {"status":"rate_limited","detail":"Shared provider request limit","checked_at":None},None
    budget.requests = recent+[now]
    pending = {"status":"pending","detail":"Lookup in progress","checked_at":None}
    lease = now+30
    db.merge(Cache(provider=provider,indicator=value,identity=fingerprint,expires=lease,result=pending))
    return None,lease


def lookup(provider, kind, value, key):
    now = time.time()
    fingerprint = identity(key)
    with LOCK, Session(engine) as db, db.begin():
        cached,lease = reserve(db,provider,value,fingerprint,now)
    if cached:
        return cached
    try:
        status,detail = read_provider(provider,kind,value,key)
    except (httpx.HTTPError, KeyError, ValueError, TypeError, AttributeError):
        status,detail = "unavailable","Provider request failed or returned invalid data"
    result = dict(status=status,detail=detail,checked_at=stamp(),cached=False)
    ttl = 60 if status not in VERIFIED else bounded("CTI_CACHE_TTL_SECONDS",86400,604800)
    with Session(engine) as db, db.begin():
        db.query(Cache).filter_by(provider=provider,indicator=value,identity=fingerprint,expires=lease).update(
            {"result":result,"expires":time.time()+ttl})
        if status=="rate_limited":
            # Conservative across account-level quotas shared by other clients.
            db.query(Budget).filter_by(provider=provider).update({"cooldown":time.time()+86400})
    return result


def enrich(message):
    rows = []
    started = time.monotonic()
    calls = 0
    for kind,value,allowed in extract(message):
        providers = list(KEYS) if kind in ("IPv4","IPv6") else ["VirusTotal"]
        for provider in providers:
            key = secret(provider)
            status,detail = "withheld","Privacy policy excludes this indicator"
            if allowed and not key:
                status,detail = "unconfigured","Provider key is missing"
            elif allowed and (calls>=4 or time.monotonic()-started>7):
                status,detail = "deferred","Investigation lookup budget reached"
            result = dict(status=status,detail=detail,checked_at=None,cached=False)
            if allowed and key and status!="deferred":
                try:
                    result = lookup(provider,kind,value,key)
                    calls += int(not result.get("cached"))
                except Exception:
                    result.update(status="unavailable",detail="Shared CTI cache unavailable")
            rows.append(dict(kind=kind,indicator=value,provider=provider,observed_at=stamp(),**result))
    return rows


def record(db, incident, rows):
    for row in rows:
        db.add(Observation(incident_id=incident.id,alert_id=incident.alert_id,indicator=row["indicator"],
            kind=row["kind"],provider=row["provider"],status=row["status"],result=row,
            identity=identity(secret(row["provider"]))))


def integrations(db):
    providers = []
    for provider in KEYS:
        fingerprint = identity(secret(provider))
        checked = Observation.result["checked_at"].as_string()
        last = db.scalar(select(Observation).where(Observation.provider==provider,
            Observation.identity==fingerprint,Observation.status.in_(VERIFIED|{"unavailable","rate_limited"}))
            .where(checked.is_not(None)).order_by(checked.desc(),Observation.id.desc()).limit(1)) if fingerprint else None
        verified = bool(last and last.status in VERIFIED and last.result.get("checked_at"))
        providers.append(dict(provider=provider,configured=bool(fingerprint),verified=verified,
            status=last.status if last else "unverified",checked_at=last.result.get("checked_at") if last else None))
    return providers
