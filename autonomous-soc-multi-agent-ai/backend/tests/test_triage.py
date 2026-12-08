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


    assert result.priority == "MEDIUM"