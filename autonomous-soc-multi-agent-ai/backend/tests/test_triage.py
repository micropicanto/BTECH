import numpy as np
import pytest

from app.core.config import settings
from app.services.slm import CATEGORIES, MODEL_ID, MODEL_REVISION, SLMTriageService
from app.services.triage import (
    AlertTriageService,
    RuleBasedTriageService,
)
from app.services.triage_types import TriageCandidate, TriageResult


def _slm_result(category, score, second_score=0.1):
    remaining = max(0.0, 1 - score - second_score)
    return TriageResult(
        alert_type=category,
        priority="MEDIUM",
        score=score,
        reason="Test-only SLM result.",
        classifier="slm",
        model_id=MODEL_ID,
        model_revision=MODEL_REVISION,
        inference_mode="cpu_onnx",
        inference_status="success",
        latency_ms=1.0,
        candidates=[
            TriageCandidate(category, score),
            TriageCandidate("Suspicious Activity", second_score),
            TriageCandidate("Unknown / Ambiguous Activity", remaining),
        ],
    )


def test_rule_baseline_preserves_bruteforce_pattern():
    result = RuleBasedTriageService().classify(
        "47 failed SSH login attempts for admin from suspicious IP"
    )

    assert result.alert_type == "Brute Force"
    assert result.priority == "HIGH"
    assert result.classifier == "regex"
    assert result.inference_mode == "regex_baseline"


def test_rule_baseline_keeps_unknown_events_for_review():
    result = RuleBasedTriageService().classify("routine system notice")

    assert result.alert_type == "Suspicious Activity"
    assert result.priority == "MEDIUM"
    assert result.confidence == 0.62


def test_rule_baseline_preserves_existing_category_matches():
    service = RuleBasedTriageService()
    persistence = service.classify(
        "An unfamiliar scheduled task was created on a test workstation."
    )
    exfiltration = service.classify(
        "Unusual outbound data transfer detected from a test host."
    )

    assert persistence.alert_type == "Suspicious Persistence"
    assert persistence.priority == "HIGH"
    assert exfiltration.alert_type == "Potential Data Exfiltration"
    assert exfiltration.priority == "HIGH"


def test_high_risk_regex_match_overrides_a_confident_benign_slm(monkeypatch):
    monkeypatch.setattr(settings, "slm_enabled", True)
    service = AlertTriageService()
    monkeypatch.setattr(
        service.slm,
        "classify",
        lambda text: _slm_result("Benign Activity", 0.90, 0.03),
    )

    result = service.classify("A trojan binary was detected on the endpoint.")

    assert result.alert_type == "Benign Activity"
    assert result.priority == "CRITICAL"
    assert result.investigation_routed is True
    assert "regex baseline" in result.routing_reason


def test_ambiguous_slm_output_is_routed(monkeypatch):
    monkeypatch.setattr(settings, "slm_enabled", True)
    service = AlertTriageService()
    monkeypatch.setattr(
        service.slm,
        "classify",
        lambda text: _slm_result("Suspicious Activity", 0.31, 0.29),
    )

    result = service.classify("An event with incomplete context.")

    assert result.uncertain is True
    assert result.investigation_routed is True
    assert "uncertain" in result.routing_reason


def test_supported_benign_event_is_stored_without_investigation_route(monkeypatch):
    monkeypatch.setattr(settings, "slm_enabled", True)
    monkeypatch.setattr(settings, "slm_benign_score_threshold", 0.72)
    monkeypatch.setattr(settings, "slm_benign_margin_threshold", 0.25)
    service = AlertTriageService()
    monkeypatch.setattr(
        service.slm,
        "classify",
        lambda text: _slm_result("Benign Activity", 0.84, 0.08),
    )

    result = service.classify(
        "Approved monthly maintenance completed during the scheduled window."
    )

    assert result.alert_type == "Benign Activity"
    assert result.priority == "LOW"
    assert result.investigation_routed is False
    assert "Manual investigation remains available" in result.routing_reason


@pytest.mark.parametrize(
    ("failure", "expected_status"),
    [
        (TimeoutError("bounded model timeout"), "timeout"),
        (ValueError("malformed ONNX output"), "error"),
    ],
)
def test_slm_failures_use_explicit_regex_fallback(
    monkeypatch,
    failure,
    expected_status,
):
    monkeypatch.setattr(settings, "slm_enabled", True)
    service = AlertTriageService()

    def fail(_text):
        raise failure

    monkeypatch.setattr(service.slm, "classify", fail)
    result = service.classify("47 failed SSH login attempts.")

    assert result.alert_type == "Brute Force"
    assert result.classifier == "regex"
    assert result.inference_mode == "regex_fallback"
    assert result.inference_status == expected_status
    assert result.investigation_routed is True
    assert result.model_id == "regex-rule-baseline"


def test_slm_rejects_malformed_and_non_finite_logits():
    with pytest.raises(ValueError, match="tensor shape"):
        SLMTriageService._rank_logits(
            np.zeros((len(CATEGORIES), 3)),
            0,
            np,
        )

    invalid = np.zeros((len(CATEGORIES), 2))
    invalid[0, 0] = np.nan
    with pytest.raises(ValueError, match="non-finite"):
        SLMTriageService._rank_logits(invalid, 0, np)


def test_actual_slm_executes_on_cpu_and_returns_ranked_candidates():
    service = SLMTriageService()
    result = service.classify(
        "Several remote access attempts failed authentication for an "
        "administrator account within a short period."
    )

    assert result.inference_status == "success"
    assert result.classifier == "slm"
    assert result.inference_mode == "cpu_onnx"
    assert result.model_id == MODEL_ID
    assert result.model_revision == MODEL_REVISION
    assert result.latency_ms > 0
    assert len(result.candidates) == 3
    assert result.candidates[0].category == result.alert_type
    assert all(0 <= candidate.score <= 1 for candidate in result.candidates)
    assert service.status(enabled=True)["artifact_checksum_verified"] is True
