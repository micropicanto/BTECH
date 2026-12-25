import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient

from app.db import database
from app.core.config import settings
from app.models.incident import Incident
from app.schemas.ai import AIAnalysis
from app.services.triage_types import TriageCandidate, TriageResult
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


database.initialize()
client = TestClient(app, base_url="https://testserver", headers={"X-SOC-Request":"1"})


@pytest.fixture(scope="module", autouse=True)
def authenticated():
    import secrets
    from app.auth import password_hash
    password = secrets.token_urlsafe()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(settings, "soc_admin_password_hash", password_hash(password))
        assert client.post("/api/auth/login", json=dict(username="admin", password=password)).status_code == 200
        yield


@pytest.fixture(autouse=True)
def disable_external_ai(monkeypatch):
    monkeypatch.setattr(settings, "ai_provider", "none")
    monkeypatch.setattr(settings, "ai_model", None)
    monkeypatch.setattr(settings, "groq_api_key", "")
    monkeypatch.setattr(settings, "ollama_enabled", False)
    monkeypatch.setattr(settings, "slm_enabled", False)


def test_health():

    response = client.get(
        "/api/health"
    )


    assert response.status_code == 200


    assert response.json()["status"] == "ok"


def test_slm_status_is_available_without_loading_or_exposing_secrets():
    response = client.get("/api/slm/status")

    assert response.status_code == 200
    status = response.json()
    assert status["enabled"] is False
    assert status["model_id"] == (
        "MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33"
    )
    assert status["inference_mode"] == "cpu_onnx"
    assert status["loaded"] is False
    assert "api_key" not in status


def test_manual_alert_runs_and_persists_real_slm_triage(monkeypatch):
    monkeypatch.setattr(settings, "slm_enabled", True)

    response = client.post(
        "/api/alerts",
        json={
            "source": "phase2-real-slm-test",
            "raw_message": (
                "An external host made numerous unsuccessful attempts to "
                "guess access credentials for a remote shell account."
            ),
        },
    )

    assert response.status_code == 200
    alert = response.json()
    assert alert["triage_classifier"] == "slm"
    assert alert["triage_model_id"] == (
        "MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33"
    )
    assert alert["triage_model_revision"] == (
        "262ae02f29173eec1c250f90804dc7edc677dcff"
    )
    assert alert["triage_inference_mode"] == "cpu_onnx"
    assert alert["triage_inference_status"] == "success"
    assert alert["triage_score"] > 0
    assert alert["triage_latency_ms"] > 0
    assert len(alert["triage_candidates"]) == 3
    assert alert["rule_baseline_category"] == "Suspicious Activity"
    assert alert["investigation_routed"] is True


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
    assert alert["triage_classifier"] == "regex"
    assert alert["triage_inference_mode"] == "regex_fallback"
    assert alert["triage_inference_status"] == "disabled"
    assert alert["investigation_routed"] is True
    assert alert["rule_baseline_category"] == "Brute Force"

    investigated = client.post(f"/api/alerts/{alert['id']}/investigate")
    assert investigated.status_code == 200
    result = investigated.json()
    assert result["verdict"] == "REQUIRES_REVIEW"
    assert result["risk_level"] == "MEDIUM"
    assert result["orchestration_engine"] == "langgraph"
    assert result["human_review_required"] is True
    assert result["graph_path"][0] == "Log Analysis Agent"
    assert result["execution_trace"][0]["status"] == "completed"
    assert any("192.0.2.44" in item for item in result["evidence"])
    assert result["ai_provider"] == "none"
    assert result["investigation_mode"] == "rule_based"
    assert result["inference_status"] == "disabled"

    retrieved = client.get(f"/api/alerts/{alert['id']}/investigation")
    assert retrieved.status_code == 200
    assert retrieved.json()["verdict"] == "REQUIRES_REVIEW"
    assert retrieved.json()["investigation_id"] == result["investigation_id"]
    assert retrieved.json()["orchestration_engine"] == "langgraph"
    assert retrieved.json()["execution_trace"] == result["execution_trace"]
    assert retrieved.json()["ai_provider"] == "none"
    assert retrieved.json()["inference_status"] == "disabled"

    listed_alert = next(
        item
        for item in client.get("/api/alerts").json()
        if item["id"] == alert["id"]
    )
    assert listed_alert["latest_verdict"] == "REQUIRES_REVIEW"
    assert listed_alert["latest_risk_level"] == "MEDIUM"
    assert listed_alert["latest_investigation_id"] == result["investigation_id"]
    assert listed_alert["latest_human_review_required"] is True
    stats = client.get("/api/dashboard/stats").json()
    assert stats["alerts_requiring_review"] >= 1

    with database.SessionLocal() as db:
        db.add(
            Incident(
                alert_id=alert["id"],
                human_review_required=False,
            )
        )
        db.commit()

    updated_alert = next(
        item
        for item in client.get("/api/alerts").json()
        if item["id"] == alert["id"]
    )
    updated_stats = client.get("/api/dashboard/stats").json()
    assert updated_alert["latest_human_review_required"] is False
    assert updated_stats["alerts_requiring_review"] == (
        stats["alerts_requiring_review"] - 1
    )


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


def test_wazuh_filters_benign_but_keeps_manual_investigation(monkeypatch):
    from app.api import routes

    monkeypatch.setattr(settings, "wazuh_webhook_token", "test-token")
    monkeypatch.setattr(
        routes.triage_service,
        "classify",
        lambda text: TriageResult(
            alert_type="Benign Activity",
            priority="LOW",
            score=0.88,
            reason="Synthetic high-margin benign classification.",
            classifier="slm",
            model_id="test-slm",
            model_revision="test-revision",
            inference_mode="cpu_onnx",
            inference_status="success",
            latency_ms=3,
            candidates=[
                TriageCandidate("Benign Activity", 0.88),
                TriageCandidate("Suspicious Activity", 0.05),
            ],
            investigation_routed=False,
            routing_reason="Synthetic test filter; manual review is available.",
        ),
    )

    response = client.post(
        "/api/integrations/wazuh/webhook",
        headers={"X-Wazuh-Token": "test-token"},
        json={
            "id": "phase2-filtered-event-test",
            "full_log": "Approved nightly maintenance completed.",
            "agent": {"name": "phase2-test"},
        },
    )

    assert response.status_code == 200
    result = response.json()
    assert result["accepted"] is True
    assert result["investigation_routed"] is False
    assert result["investigation_status"] == "filtered"
    assert result["investigation"] is None

    alert = client.get("/api/alerts").json()[0]
    assert alert["id"] == result["alert_id"]
    assert alert["status"] == "triaged"
    assert alert["triage_classifier"] == "slm"
    assert alert["triage_score"] == 0.88
    assert alert["investigation_routed"] is False

    investigated = client.post(
        f"/api/alerts/{alert['id']}/investigate"
    )
    assert investigated.status_code == 200
    assert investigated.json()["alert"]["id"] == alert["id"]


def test_wazuh_event_id_deduplicates_automatic_investigation(monkeypatch):
    monkeypatch.setattr(settings, "wazuh_webhook_token", "test-token")
    payload = {
        "id": "phase2-idempotent-event-test",
        "full_log": "Failed SSH login for admin from 192.0.2.44",
        "agent": {"name": "phase2-idempotent"},
    }

    first = client.post(
        "/api/integrations/wazuh/webhook",
        headers={"X-Wazuh-Token": "test-token"},
        json=payload,
    )
    second = client.post(
        "/api/integrations/wazuh/webhook",
        headers={"X-Wazuh-Token": "test-token"},
        json=payload,
    )

    assert first.status_code == 200
    assert second.status_code == 200
    assert first.json()["alert_id"] == second.json()["alert_id"]
    assert first.json()["investigation_status"] == "completed"
    assert second.json()["investigation_status"] == "completed"
    with database.SessionLocal() as db:
        assert (
            db.query(Incident)
            .filter(Incident.alert_id == first.json()["alert_id"])
            .count()
            == 1
        )


def test_selected_run_stays_bound_to_alert():
    def create():
        return client.post("/api/alerts", json={"raw_message":"Repeated failed SSH logins on test-server"}).json()["id"]

    first, other = create(), create()
    path = f"/api/alerts/{first}"
    older = client.post(path + "/investigate").json()["investigation_id"]
    newer = client.post(path + "/investigate").json()["investigation_id"]
    assert older != newer
    assert client.get(path + "/investigation").json()["investigation_id"] == newer
    query = {"investigation_id":older}
    selected = client.get(path + "/investigation", params=query).json()
    assert selected["investigation_id"] == older and selected["human_review_required"]
    assert client.get(f"/api/alerts/{other}/investigation", params=query).status_code == 404
    assert client.get(path + "/investigation", params={"investigation_id":"missing"}).status_code == 404
