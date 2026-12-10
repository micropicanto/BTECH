import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient

from app.db import database
from app.core.config import settings
from app.models.incident import Incident
from app.schemas.ai import AIAnalysis
from app.services.inference import InferenceResult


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


@pytest.fixture(autouse=True)
def disable_external_ai(monkeypatch):
    monkeypatch.setattr(settings, "ai_provider", "none")
    monkeypatch.setattr(settings, "ai_model", None)
    monkeypatch.setattr(settings, "groq_api_key", "")
    monkeypatch.setattr(settings, "ollama_enabled", False)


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
    assert result["ai_provider"] == "none"
    assert result["investigation_mode"] == "rule_based"
    assert result["inference_status"] == "disabled"

    retrieved = client.get(f"/api/alerts/{alert['id']}/investigation")
    assert retrieved.status_code == 200
    assert retrieved.json()["verdict"] == "LIKELY_MALICIOUS"
    assert retrieved.json()["ai_provider"] == "none"
    assert retrieved.json()["inference_status"] == "disabled"


def test_ai_status_reports_provider_and_last_inference(monkeypatch):
    with database.SessionLocal() as db:
        db.query(Incident).delete()
        db.commit()

    monkeypatch.setattr(settings, "ai_provider", "groq")
    monkeypatch.setattr(settings, "ai_model", None)
    monkeypatch.setattr(settings, "groq_api_key", "")
    response = client.get("/api/ai/status")

    assert response.status_code == 200
    assert response.json()["provider"] == "groq"
    assert response.json()["model"] == "openai/gpt-oss-20b"
    assert response.json()["status"] == "missing_api_key"
    assert response.json()["last_inference_status"] == "not_run"
    assert "api_key" not in response.json()


def test_structured_ai_result_and_metadata_persist(monkeypatch):
    analysis = AIAnalysis(
        summary="The alert reports repeated failed SSH logins.",
        evidence=["The alert text contains repeated authentication failures."],
        hypotheses=[],
        missing_information=["Whether a login succeeded."],
        uncertainty="The alert does not contain authentication outcomes.",
        recommendations=["Review authentication logs for successful logins."],
    )
    monkeypatch.setattr(settings, "ai_provider", "groq")
    monkeypatch.setattr(settings, "ai_model", None)
    monkeypatch.setattr(settings, "groq_api_key", "test-key-not-a-real-secret")
    monkeypatch.setattr(
        "app.services.agents.run_inference",
        lambda alert, source: InferenceResult(
            provider="groq",
            model="openai/gpt-oss-20b",
            status="success",
            analysis=analysis,
        ),
    )

    created = client.post(
        "/api/alerts",
        json={
            "source": "synthetic-test",
            "raw_message": "Failed SSH login for test-user from 192.0.2.88",
        },
    )
    result = client.post(f"/api/alerts/{created.json()['id']}/investigate")
    saved = client.get(
        f"/api/alerts/{created.json()['id']}/investigation"
    )
    status = client.get("/api/ai/status")

    assert result.status_code == 200
    assert result.json()["ai_provider"] == "groq"
    assert result.json()["ai_model"] == "openai/gpt-oss-20b"
    assert result.json()["investigation_mode"] == "ai_assisted"
    assert result.json()["inference_status"] == "success"
    assert result.json()["ai_analysis"]["hypotheses"] == []
    assert saved.json()["ai_analysis"]["summary"] == analysis.summary
    assert saved.json()["ai_provider"] == "groq"
    assert status.json()["last_inference_provider"] == "groq"
    assert status.json()["last_inference_status"] == "success"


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