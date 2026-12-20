from types import SimpleNamespace
from app.knowledge.grounding import ground
from app.knowledge.retrieval import corpus
from app.services.agents import Orchestrator
from app.services import correlation


def test_mapping_preserves_context():
    p = dict(next(v for v in corpus()[1].values() if v.get("technique")=="T1059.001"),citation_id="S1")
    evidence = {"passages":[p]}
    assert ground(evidence,"PowerShell script executed")["mappings"][0]["citation_id"]=="S1"
    item = SimpleNamespace(citation_id="S1",excerpt=p["text"],observation="PowerShell script executed")
    for message in ("Unspecified endpoint event","PowerShell documentation","No PowerShell script executed"):
        assert not ground(evidence,message,[item])["mappings"]


def test_no_detections_preserve_correlated_risk(monkeypatch):
    graph = Orchestrator()
    events = [dict(alert_id=1,stage="Successful login",occurred_at="2026-01-01T00:00:00Z"),
              dict(alert_id=2,stage="File transfer",occurred_at="2026-01-01T00:01:00Z")]
    monkeypatch.setattr(correlation,"analyze",lambda _:dict(status="strong",timeline=events,reason="Matched account and host"))
    for rows in ([],[dict(provider="VirusTotal",indicator="1.1.1.1",kind="IPv4",status="no_detections",detail="No detections")]):
        monkeypatch.setattr(graph.cti,"run",lambda message: rows)
        result = graph.investigate("File transfer","Potential Data Exfiltration","MEDIUM")
        assert result.risk_level=="HIGH" and result.human_review_required
