from app.services.triage import SLMTriageService


def test_bruteforce_triage():

    result = SLMTriageService().classify(

        "47 failed SSH login attempts "
        "for admin from suspicious IP"
    )


    assert result.alert_type == "Brute Force"

    assert result.priority == "HIGH"


def test_unknown_is_review():

    result = SLMTriageService().classify(
        "routine system notice"
    )


    assert result.alert_type == "Suspicious Activity"

    assert result.priority == "MEDIUM"

    assert result.confidence == 0.62


def test_scheduled_task_gets_a_specific_category():
    result = SLMTriageService().classify(
        "An unfamiliar scheduled task was created on a test workstation."
    )

    assert result.alert_type == "Suspicious Persistence"
    assert result.priority == "HIGH"


def test_data_exfiltration_gets_a_specific_category():
    result = SLMTriageService().classify(
        "Unusual outbound data transfer detected from a test host."
    )

    assert result.alert_type == "Potential Data Exfiltration"
    assert result.priority == "HIGH"