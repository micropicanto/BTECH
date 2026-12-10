from app.schemas.ai import AIAnalysis, AIHypothesis
from app.services.agents import Orchestrator
from app.services.inference import InferenceResult


def test_report_includes_validated_ai_assessment(monkeypatch):
    analysis = AIAnalysis(
        summary="The alert describes repeated SSH authentication failures.",
        evidence=["The alert text reports failed SSH logins."],
        hypotheses=[
            AIHypothesis(
                hypothesis="The activity may be an unauthorized login attempt.",
                confidence=0.72,
                supporting_evidence=["Multiple failed SSH attempts are reported."],
                contradicting_evidence=[],
            )
        ],
        missing_information=["Whether any login succeeded."],
        uncertainty="The alert contains no authentication outcome or host logs.",
        recommendations=["Check authentication logs for successful logins."],
    )
    monkeypatch.setattr(
        "app.services.agents.run_inference",
        lambda alert, source: InferenceResult(
            provider="groq",
            model="openai/gpt-oss-20b",
            status="success",
            analysis=analysis,
        ),
    )

    result = Orchestrator().investigate(
        "Failed SSH login for admin from 192.0.2.44",
        "Brute Force",
        "HIGH",
        source="test-workstation",
        confidence=0.94,
        triage_reason="Matched configured login-failure indicators.",
    )

    assert result.verdict == "REQUIRES_REVIEW"
    assert result.risk_level == "MEDIUM"
    assert "test-workstation" in result.summary
    assert "failed SSH" in " ".join(result.evidence)
    assert result.ai_provider == "groq"
    assert result.ai_model == "openai/gpt-oss-20b"
    assert result.investigation_mode == "ai_assisted"
    assert result.ai_analysis.hypotheses[0].confidence == 0.72
    assert "authentication logs" in result.recommendation
    assert result.orchestration_engine == "langgraph"
    assert result.human_review_required is True
    assert result.graph_path == [
        "Log Analysis Agent",
        "Threat Intelligence Agent",
        "Related Event Analysis Agent",
        "Investigation Agent",
        "LLM Reasoning Agent",
        "Risk Assessment Agent",
        "Report Generation Agent",
        "Decision and Response Recommendation Engine",
    ]
    assert [entry["order"] for entry in result.execution_trace] == list(
        range(1, 9)
    )
    assert result.execution_trace[1]["status"] == "unavailable"
    assert result.execution_trace[2]["status"] == "unavailable"
    assert result.execution_trace[4]["status"] == "completed"
    assert result.execution_trace[3]["selected_branch"] == "llm_reasoning"
    assert any("not independently verified" in item for item in result.evidence)


def test_rule_based_fallback_is_preserved_when_ai_is_not_configured(monkeypatch):
    monkeypatch.setattr(
        "app.services.agents.run_inference",
        lambda alert, source: InferenceResult(
            provider="groq",
            model="openai/gpt-oss-20b",
            status="missing_api_key",
        ),
    )

    result = Orchestrator().investigate(
        "An unfamiliar scheduled task was created.",
        "Suspicious Persistence",
        "HIGH",
        source="test-source",
        confidence=0.88,
        triage_reason="Matched a persistence indicator.",
    )

    assert result.investigation_mode == "rule_based_fallback"
    assert result.inference_status == "missing_api_key"
    assert result.ai_analysis is None
    assert any("rule-based results are retained" in item for item in result.evidence)
    assert "creator" in result.recommendation
    assert next(
        entry
        for entry in result.execution_trace
        if entry["node_name"] == "LLM Reasoning Agent"
    )["status"] == "unavailable"


def test_low_risk_automatic_route_skips_llm_but_completes_graph(monkeypatch):
    def unexpected_inference(*args, **kwargs):
        raise AssertionError("low-risk filtered alert must not call inference")

    monkeypatch.setattr(
        "app.services.agents.run_inference",
        unexpected_inference,
    )

    result = Orchestrator().investigate(
        "Routine scheduled inventory completed successfully.",
        "Benign Activity",
        "LOW",
        source="test-source",
        triage_classifier="slm",
        triage_inference_mode="cpu_onnx",
        triage_uncertain=False,
        investigation_routed=False,
        automatic=True,
    )

    assert result.inference_status == "not_run"
    assert result.risk_level == "LOW"
    assert result.verdict == "REQUIRES_REVIEW"
    skipped = next(
        entry
        for entry in result.execution_trace
        if entry["node_name"] == "LLM Reasoning Agent"
    )
    assert skipped["status"] == "skipped"
    assert "LLM Reasoning Agent" not in result.graph_path
    assert "manual investigation remains available" in skipped["details"]


def test_critical_indicator_overrides_low_priority_filtering(monkeypatch):
    monkeypatch.setattr(
        "app.services.agents.run_inference",
        lambda alert, source: InferenceResult(
            provider="none",
            model=None,
            status="disabled",
        ),
    )
    result = Orchestrator().investigate(
        "The endpoint reported ransomware encrypting files.",
        "Malware",
        "LOW",
        source="test-source",
        triage_classifier="slm",
        triage_uncertain=False,
        investigation_routed=False,
        automatic=True,
    )

    assert result.risk_level == "HIGH"
    assert result.inference_status == "disabled"
    assert next(
        entry
        for entry in result.execution_trace
        if entry["node_name"] == "LLM Reasoning Agent"
    )["status"] == "unavailable"
    assert next(
        entry
        for entry in result.execution_trace
        if entry["node_name"] == "Investigation Agent"
    )["selected_branch"] == "llm_reasoning"
    assert result.verdict == "REQUIRES_REVIEW"


def test_uncertain_classification_routes_automatic_investigation(monkeypatch):
    monkeypatch.setattr(
        "app.services.agents.run_inference",
        lambda alert, source: InferenceResult(
            provider="groq",
            model="openai/gpt-oss-20b",
            status="rate_limited",
        ),
    )
    result = Orchestrator().investigate(
        "The endpoint reported an unfamiliar scheduled job.",
        "Benign Activity",
        "LOW",
        source="wazuh-test",
        triage_uncertain=True,
        investigation_routed=False,
        automatic=True,
    )

    assert result.inference_status == "rate_limited"
    assert next(
        entry
        for entry in result.execution_trace
        if entry["node_name"] == "LLM Reasoning Agent"
    )["status"] == "unavailable"
    assert next(
        entry
        for entry in result.execution_trace
        if entry["node_name"] == "Investigation Agent"
    )["selected_branch"] == "llm_reasoning"


def test_manual_override_runs_llm_for_low_risk_alert(monkeypatch):
    calls = []

    def inference(alert, source):
        calls.append((alert, source))
        return InferenceResult(
            provider="groq",
            model="openai/gpt-oss-20b",
            status="missing_api_key",
        )

    monkeypatch.setattr("app.services.agents.run_inference", inference)
    result = Orchestrator().investigate(
        "Routine scheduled inventory completed successfully.",
        "Benign Activity",
        "LOW",
        source="analyst-override",
        investigation_routed=False,
    )

    assert calls == [
        ("Routine scheduled inventory completed successfully.", "analyst-override")
    ]
    assert result.inference_status == "missing_api_key"
    assert "LLM Reasoning Agent" in result.graph_path


def test_failed_node_is_traced_and_graph_uses_safe_fallback(monkeypatch):
    def fail_log(self, message, source):
        raise RuntimeError("sensitive exception text must not be persisted")

    monkeypatch.setattr("app.services.agents.LogAnalysisAgent.run", fail_log)
    result = Orchestrator().investigate(
        "Failed SSH login from 192.0.2.77",
        "Brute Force",
        "HIGH",
    )

    log_trace = result.execution_trace[0]
    assert log_trace["node_name"] == "Log Analysis Agent"
    assert log_trace["status"] == "failed"
    assert log_trace["error_type"] == "RuntimeError"
    assert all(
        "sensitive exception text" not in str(entry)
        for entry in result.execution_trace
    )
    assert result.verdict == "REQUIRES_REVIEW"


def test_failed_investigation_node_keeps_conservative_llm_route(monkeypatch):
    def fail_investigation(self, *args, **kwargs):
        raise RuntimeError("investigation node unavailable")

    monkeypatch.setattr(
        "app.services.agents.InvestigationAgent.run",
        fail_investigation,
    )
    monkeypatch.setattr(
        "app.services.agents.run_inference",
        lambda alert, source: InferenceResult(
            provider="none",
            model=None,
            status="disabled",
        ),
    )

    result = Orchestrator().investigate(
        "The endpoint reported ransomware encrypting files.",
        "Malware",
        "LOW",
        source="wazuh-test",
        triage_uncertain=False,
        investigation_routed=False,
        automatic=True,
    )

    investigation_trace = next(
        entry
        for entry in result.execution_trace
        if entry["node_name"] == "Investigation Agent"
    )
    llm_trace = next(
        entry
        for entry in result.execution_trace
        if entry["node_name"] == "LLM Reasoning Agent"
    )
    assert investigation_trace["status"] == "failed"
    assert investigation_trace["selected_branch"] == "llm_reasoning"
    assert llm_trace["status"] == "unavailable"
    assert result.inference_status == "disabled"
    assert result.verdict == "REQUIRES_REVIEW"


def test_graph_state_is_request_scoped_between_investigations(monkeypatch):
    monkeypatch.setattr(
        "app.services.agents.run_inference",
        lambda alert, source: InferenceResult(
            provider="none",
            model=None,
            status="disabled",
        ),
    )
    orchestrator = Orchestrator()
    first = orchestrator.investigate(
        "Failed SSH login from 192.0.2.11",
        "Brute Force",
        "HIGH",
        source="first-source",
    )
    second = orchestrator.investigate(
        "Routine inventory completed.",
        "Benign Activity",
        "LOW",
        source="second-source",
    )

    assert "first-source" in " ".join(first.evidence)
    assert "first-source" not in " ".join(second.evidence)
    assert second.execution_trace[0]["order"] == 1
    assert second.investigation_id != first.investigation_id
