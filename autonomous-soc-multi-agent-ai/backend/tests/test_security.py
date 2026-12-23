import secrets
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import auth
from app.main import app
from app.db import database
from app.core.config import settings
from app.services.correlation import describe
from app.api import routes


@pytest.fixture
def workspace(monkeypatch):
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread":False})
    database.Base.metadata.create_all(engine)
    sessions = sessionmaker(engine)
    def db():
        with sessions() as session:
            yield session
    monkeypatch.setitem(app.dependency_overrides, database.get_db, db)
    monkeypatch.setattr(database, "SessionLocal", sessions)
    monkeypatch.setattr(settings, "slm_enabled", False)
    monkeypatch.setattr(settings, "ai_provider", "none")
    client = TestClient(app, base_url="https://testserver", headers={"X-SOC-Request":"1"})
    yield client, sessions
    engine.dispose()


def test_boundary(workspace,monkeypatch):
    c, sessions = workspace
    for path in ("docs","openapi.json","redoc","alerts","alerts/1/investigation","alerts/1/correlation",
                 "incidents","cti","cti/status","ai/status","slm/status","dashboard/stats","knowledge"):
        assert c.get("/api/"+path).status_code == 401
    for path in ("/api/docs", "/api/openapi.json"):
        navigation = c.get(path, headers={"Sec-Fetch-Mode":"navigate", "Accept":"text/html"})
        assert navigation.status_code == 401 and "location.replace" in navigation.text
        assert "SwaggerUIBundle" not in navigation.text and "paths" not in navigation.text
        assert c.get(path+"?entry=workspace").status_code == 401
    assert c.post("/api/alerts/1/investigate").status_code == 401
    assert c.post("/api/alerts",json={"raw_message":"synthetic"}).status_code == 401
    assert c.post("/api/alerts",content=b"x"*65537).status_code == 413
    for role in ("analyst","admin"):
        password = secrets.token_urlsafe()
        monkeypatch.setattr(settings,"soc_"+role+"_password_hash", auth.password_hash(password))
        payload = {"username":role,"password":password}
        response = c.post("/api/auth/login",json=payload)
        assert response.status_code == 200
        assert all(flag in response.headers["set-cookie"].lower() for flag in ("secure","httponly","samesite=strict"))
        for path in ("/api/docs", "/api/openapi.json", "/api/docs?entry=workspace"):
            result = c.get(path)
            assert result.status_code == (403 if role=="analyst" else 200)
            if role == "admin":
                assert "session;dur=" in result.headers["server-timing"]
                assert "no-store" in result.headers["cache-control"]
        assert c.get("/api/alerts").status_code == 200
        assert c.post("/api/auth/logout",headers={"Origin":"https://example.org"}).status_code == 403
        token = c.cookies.get(auth.COOKIE)
        if role == "admin":
            with sessions() as db:
                db.get(auth.Session,auth.digest(token)).expires = 1
                db.commit()
        else:
            assert c.post("/api/auth/logout").status_code == 200
        for path in ("/api/alerts", "/api/docs", "/api/openapi.json"):
            assert c.get(path,headers={"Cookie":auth.COOKIE+"="+token}).status_code == 401


def test_login_limit(workspace):
    c,_ = workspace
    for i in range(11):
        result = c.post("/api/auth/login",json=dict(username="unknown",password="invalid"))
        assert result.status_code == (401 if i<10 else 429)


def test_webhook_retry(workspace,monkeypatch):
    c,_ = workspace
    token = secrets.token_urlsafe()
    monkeypatch.setattr(settings,"wazuh_webhook_token",token)
    path="/api/integrations/wazuh/webhook"
    payload=dict(id="lab.1",agent=dict(name="lab",id="002"),data=dict(srcip="192.0.2.10"),
        rule=dict(id="5710",level=5),timestamp="2026-01-02T12:00:00Z",full_log="Repeated failed SSH logins")
    for headers in ({},{"X-Wazuh-Token":"invalid"}):
        assert c.post(path,json=payload,headers=headers).status_code == 401
    c.headers.update({"X-Wazuh-Token":token,"X-SOC-Contract-Test":"1"})
    with monkeypatch.context() as patch:
        patch.setattr(routes,"_investigate_alert",lambda *a,**kw:1/0)
        assert c.post(path,json=payload).json()["investigation_status"]=="failed"
    result=c.post(path,json=payload).json()
    assert result["investigation_status"]=="completed"
    event=result["investigation"]["correlation"]["timeline"][0]
    assert event["wazuh"]["rule_id"]=="5710" and event["entities"]["host"]=="lab"
    assert event["occurred_at"]!=event["ingested_at"]


def test_host():
    alert=SimpleNamespace(id=44,raw_message="Failed login for account testadmin on phase6-test-server from 1.1.1.1",
        source="lab",alert_type="Authentication",created_at=datetime.now(timezone.utc))
    assert describe(alert).facts["entities"]["host"]=="phase6-test-server"
    assert describe(alert,{"host":"ACTUAL"}).facts["entities"]["host"]=="actual"
    assert describe(alert).occurred is None
