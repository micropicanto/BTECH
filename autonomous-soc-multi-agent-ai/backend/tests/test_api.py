from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient

from app.db import database


test_engine = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
database.engine = test_engine
database.SessionLocal = sessionmaker(
    bind=test_engine,
    autocommit=False,
    autoflush=False,
)

from app.main import app


client = TestClient(app)


def test_health():

    response = client.get(
        "/api/health"
    )


    assert response.status_code == 200


    assert response.json()["status"] == "ok"


def test_swagger_docs_and_openapi_are_available_under_api_prefix():
    docs = client.get("/api/docs")
    assert docs.status_code == 200
    assert "swagger-ui" in docs.text

    schema = client.get("/api/openapi.json")
    assert schema.status_code == 200
    assert "/api/health" in schema.json()["paths"]


def test_local_data_import_preserves_alert_and_investigation():
    payload = {
        "alerts": [
            {
                "id": 9001,
                "source": "migration-check",
                "raw_message": "Failed SSH login from 192.0.2.99",
                "alert_type": "Brute Force",
                "priority": "HIGH",
                "confidence": 0.9,
                "status": "investigated",
                "reason": "Repeated failed logins",
                "created_at": "2026-01-01T00:00:00Z",
            }
        ],
        "incidents": [
            {
                "id": 9101,
                "alert_id": 9001,
                "verdict": "LIKELY_MALICIOUS",
                "risk_level": "HIGH",
                "summary": "Repeated SSH login failures",
                "recommendation": "Review the source host",
                "evidence": ["192.0.2.99"],
                "created_at": "2026-01-01T00:01:00Z",
            }
        ],
    }

    imported = client.post("/api/admin/local-data-import", json=payload)
    assert imported.status_code == 200
    result = imported.json()
    assert result["alerts_imported"] == 1
    assert result["investigations_imported"] == 1

    repeated = client.post("/api/admin/local-data-import", json=payload)
    assert repeated.status_code == 200
    assert repeated.json()["alerts_imported"] == 0
    assert repeated.json()["investigations_imported"] == 0

    alert_id = result["alert_id_map"]["9001"]
    stored = client.get(f"/api/alerts/{alert_id}/investigation")
    assert stored.status_code == 200
    assert stored.json()["summary"] == "Repeated SSH login failures"


def test_create_and_investigate_alert():
    created = client.post(
        "/api/alerts",
        json={
            "source": "api-test",
            "raw_message": "Failed SSH login for admin from 192.0.2.44",
        },
    )
    assert created.status_code == 200
    alert = created.json()
    assert alert["alert_type"] == "Brute Force"

    investigated = client.post(f"/api/alerts/{alert['id']}/investigate")
    assert investigated.status_code == 200
    result = investigated.json()
    assert result["verdict"] == "LIKELY_MALICIOUS"
    assert any("192.0.2.44" in item for item in result["evidence"])

    retrieved = client.get(f"/api/alerts/{alert['id']}/investigation")
    assert retrieved.status_code == 200
    assert retrieved.json()["verdict"] == "LIKELY_MALICIOUS"


def test_alert_validation_rejects_blank_message():
    response = client.post(
        "/api/alerts",
        json={"source": "api-test", "raw_message": "   "},
    )
    assert response.status_code == 422


def test_missing_alert_investigation_returns_not_found():
    response = client.get("/api/alerts/999999/investigation")
    assert response.status_code == 404


def test_wazuh_webhook_fails_closed_without_token(monkeypatch):
    from app.api import routes

    monkeypatch.setattr(routes.settings, "wazuh_webhook_token", "")
    response = client.post(
        "/api/integrations/wazuh/webhook",
        json={"full_log": "Test alert"},
    )
    assert response.status_code == 503