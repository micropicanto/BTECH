import json
import pytest
from app.knowledge import retrieval as knowledge
from app.services.agents import Orchestrator
from app.services.inference import GroqProvider
from app.core.config import settings


def test_filtered_route_skips_model_and_retrieval(monkeypatch):
    monkeypatch.setenv("SOC_VECTOR_BACKEND","chroma")
    def unexpected(*args):pytest.fail("Filtered alert triggered external reasoning or retrieval")
    monkeypatch.setattr(knowledge,"search",unexpected)
    monkeypatch.setattr("app.services.agents.run_inference",unexpected)
    r=Orchestrator().investigate("Routine inventory completed successfully.","Benign Activity","LOW",
        triage_classifier="slm",triage_inference_mode="cpu_onnx",triage_uncertain=False,
        investigation_routed=False,automatic=True)
    assert r.retrieval["status"]=="skipped" and r.human_review_required

def test_store_failure_preserves_completed_investigation(monkeypatch):
    monkeypatch.setenv("SOC_VECTOR_BACKEND","pgvector")
    monkeypatch.delenv("SOC_VECTOR_DSN",raising=False)
    monkeypatch.setattr(settings,"ai_provider","none")
    r=Orchestrator().investigate("PowerShell activity reported outside maintenance.","Suspicious Activity","HIGH")
    assert r.retrieval["status"]=="unavailable"
    assert any(e["node_name"]=="Knowledge Retrieval" and e["status"]=="unavailable" for e in r.execution_trace)
    assert r.human_review_required and r.evidence

def test_reasoning_receives_one_bounded_redacted_context_and_validates_selection(monkeypatch):
    p=dict(next(x for x in knowledge.corpus()[1].values() if x["source"]=="Project"),citation_id="S1")
    result=dict(passages=[p],status="success",reason=None,backend="chroma")
    monkeypatch.setenv("SOC_VECTOR_BACKEND","chroma")
    monkeypatch.setattr(knowledge,"search",lambda *a:result)
    monkeypatch.setattr(settings,"ai_provider","groq")
    monkeypatch.setattr(settings,"groq_api_key","fixture")
    calls=[]
    def generate(self,model,user_prompt,timeout):
        payload=json.loads(user_prompt)
        assert "test-private-value" not in user_prompt
        assert payload["knowledge"]==[{k:p[k] for k in ("citation_id","title","text")}]
        calls.append(model)
        return json.dumps(dict(summary="Synthetic model assessment",evidence=[],hypotheses=[],
            missing_information=[],uncertainty="Analyst verification required",recommendations=[],
            source_selections=[dict(citation_id=id,excerpt=p["text"],observation="") for id in ("S1","invented")]))
    monkeypatch.setattr(GroqProvider,"generate",generate)
    r=Orchestrator().investigate("Failed sign-ins, password=test-private-value","Authentication Failures","HIGH")
    assert len(calls)==1 and r.inference_status=="success"
    assert r.retrieval["unsupported_selections"]==1
    assert r.retrieval["claims"]==[{"text":p["text"],"citation_id":"S1","origin":"Model-selected playbook"}]
    assert r.ai_analysis.source_selections==[]


def test_empty_index_is_unavailable(monkeypatch):
    class Empty:
        def inventory(self):return {}
    monkeypatch.setattr(knowledge,"store",lambda *a:Empty())
    assert not knowledge.status()["available"]
    assert knowledge.search("PowerShell activity")["status"]=="unavailable"

def test_snapshot_survives_retrieval_revision_change(monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app
    from app.api import routes
    from app.db import database
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    eng=create_engine("sqlite://",poolclass=StaticPool,connect_args={"check_same_thread":False})
    database.Base.metadata.create_all(eng)
    sessions=sessionmaker(eng)
    def db():
        with sessions() as session:yield session
    monkeypatch.setitem(app.dependency_overrides,database.get_db,db)
    monkeypatch.setenv("SOC_VECTOR_BACKEND","chroma")
    monkeypatch.setattr(routes,"orchestrator",Orchestrator())
    monkeypatch.setattr(settings,"ai_provider","none")
    monkeypatch.setattr(settings,"slm_enabled",False)
    passage=dict(next(p for p in knowledge.corpus()[1].values() if p["source"]=="Project"),citation_id="S1")
    monkeypatch.setattr(knowledge,"search",lambda *_:dict(status="success",reason=None,backend="chroma",
        corpus_revision="snapshot-fixture",passages=[passage]))
    from app.auth import current
    monkeypatch.setitem(app.dependency_overrides,current,lambda:None)
    client=TestClient(app)
    alert=client.post("/api/alerts",json={"raw_message":"Unexpected privilege escalation reported","source":"local-test"}).json()
    path="/api/alerts/"+str(alert["id"])
    initial=client.post(path+"/investigate").json()["retrieval"]
    monkeypatch.setattr(knowledge,"search",lambda *_:pytest.fail("Historical read performed fresh retrieval"))
    saved=client.get(path+"/investigation").json()["retrieval"]
    assert saved==initial and saved["passages"][0]["text"]==passage["text"]
    eng.dispose()
