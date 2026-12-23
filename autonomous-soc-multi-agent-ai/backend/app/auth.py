"""One shared SOC workspace. Only an administrator may access the API console."""
import hashlib
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.security import APIKeyCookie
from pydantic import BaseModel, Field, SecretStr
from sqlalchemy import Column, Integer, String, delete, text

from app.core.config import settings
from app.db import database
from app.db.database import Base, get_db


class Session(Base):
    __tablename__ = "soc_sessions_v1"
    key = Column(String(64), primary_key=True)
    role = Column(String(12), nullable=False)
    revision = Column(String(64), nullable=False)
    expires = Column(Integer, nullable=False, index=True)


class Budget(Base):
    __tablename__ = "soc_request_budget_v1"
    key = Column(String(64), primary_key=True)
    count = Column(Integer, nullable=False)
    expires = Column(Integer, nullable=False)


class Login(BaseModel):
    username: str = Field(max_length=64)
    password: SecretStr = Field(max_length=256)


router = APIRouter(tags=["Authentication"])
COOKIE = "__Host-soc"
cookie = APIKeyCookie(name=COOKIE, auto_error=False)
TTL = 8 * 3600


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def password_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    value = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)
    return salt.hex() + ":" + value.hex()


def credential(role):
    return {"admin": settings.soc_admin_password_hash,
            "analyst": settings.soc_analyst_password_hash}.get(role, "").strip()


def limit(db, bucket, maximum, seconds):
    # Serialize a small fixed set of workspace counters across serverless workers.
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:bucket))"), {"bucket": bucket})
    now = int(time.time())
    row = db.get(Budget, bucket)
    if not row or row.expires <= now:
        db.merge(Budget(key=bucket, count=1, expires=now + seconds))
    elif row.count >= maximum:
        raise HTTPException(429, "Too many attempts. Try later.")
    else:
        row.count += 1
    db.commit()


def csrf(request: Request):
    if request.method not in ("GET", "HEAD"):
        origin = request.headers.get("origin")
        if (request.headers.get("x-soc-request") != "1" or
                request.headers.get("sec-fetch-site") == "cross-site" or
                (origin and origin not in ("https://" + request.headers["host"], str(request.base_url).rstrip("/")))):
            raise HTTPException(403, "Same-origin request required")


def required_cookie(token=Depends(cookie)):
    if not token:
        raise HTTPException(401, "Sign in required")
    return token


def validate_session(db, token):
    session = db.get(Session, digest(token))
    if (not session or session.expires <= time.time() or not credential(session.role)
            or session.revision != digest(credential(session.role))):
        raise HTTPException(401, "Sign in required")
    return session


def current(request: Request, token=Depends(required_cookie), db=Depends(get_db)):
    session = validate_session(db, token)
    csrf(request)
    if request.method == "POST":
        limit(db, "operations:" + session.role, 30, 60)
    return session


def admin(request: Request, token=Depends(required_cookie)):
    # Login initializes the session table. Read-only docs need no application DDL
    # or schema introspection, even on a newly started function instance.
    started = time.perf_counter()
    with database.SessionLocal() as db:
        if validate_session(db, token).role != "admin":
            raise HTTPException(403, "Administrator required")
    request.state.auth_ms = (time.perf_counter() - started) * 1000


@router.post("/auth/login", dependencies=[Depends(csrf)], summary="Start an eight-hour workspace session")
def login(data: Login, response: Response, request: Request, db=Depends(get_db)):
    old = request.cookies.get(COOKIE)
    encoded = credential(data.username)
    bucket = "login:" + (data.username if data.username in ("admin","analyst") else "other")
    limit(db, bucket, 10, 300)
    try:
        salt = bytes.fromhex(encoded.split(":")[0])
    except ValueError:
        salt = b""
    candidate = password_hash(data.password.get_secret_value(), salt)
    if not secrets.compare_digest(candidate.encode(), encoded.encode()):
        raise HTTPException(401, "Invalid credentials")
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    db.execute(delete(Session).where((Session.expires <= now) | (Session.key == digest(old or ""))))
    db.add(Session(key=digest(token), role=data.username, expires=now + TTL, revision=digest(encoded)))
    db.commit()
    response.set_cookie(COOKIE, token, secure=True, httponly=True, samesite="strict", max_age=TTL)
    return {"role": data.username, "expires": now + TTL}


@router.get("/auth/session", summary="Read current role and expiration")
def identity(user=Depends(current)):
    return {"role": user.role, "expires": user.expires}


@router.post("/auth/logout", dependencies=[Depends(csrf)], summary="Revoke this browser session")
def logout(response: Response, token=Depends(cookie), db=Depends(get_db)):
    if token:
        db.execute(delete(Session).where(Session.key == digest(token)))
        db.commit()
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")
    return {"signed_out": True}
