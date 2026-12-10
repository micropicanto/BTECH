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

    assert result.verdict == "LIKELY_MALICIOUS"
    assert result.risk_level == "HIGH"
    assert "test-workstation" in result.summary
    assert "failed SSH" in " ".join(result.evidence)
    assert result.ai_provider == "groq"
    assert result.ai_model == "openai/gpt-oss-20b"
    assert result.investigation_mode == "ai_assisted"
    assert result.ai_analysis.hypotheses[0].confidence == 0.72
    assert "authentication logs" in result.recommendation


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
