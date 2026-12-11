import pytest

from src.agents import workflow
from src.agents.contracts import MitreMappingResult
from src.agents.risk_agent import risk_assessment_agent
from src.risk import compute_risk_score


def _event(
    *,
    event_id="event-1",
    rule_severity=0,
    classifier_confidence=0.8,
    anomaly_score=0.1,
    historical_count=0,
    asset_criticality=0.4,
    predicted_attack=False,
    stored_score=True,
):
    computed = compute_risk_score(
        rule_severity=rule_severity,
        classifier_confidence=classifier_confidence,
        anomaly_score=anomaly_score,
        historical_count=historical_count,
        correlated_events=historical_count,
        asset_criticality=asset_criticality,
        predicted_attack=predicted_attack,
    )
    event = {
        "event_id": event_id,
        "timestamp": "2026-12-10T00:00:00Z",
        "prediction": "ATTACK" if predicted_attack else "BENIGN",
        "confidence": classifier_confidence,
        "anomaly_score": anomaly_score,
        "severity": computed["severity"],
        "evidence": {
            "rules": {
                "severity": rule_severity,
                "matched": rule_severity > 0,
                "rules": (
                    [{"name": "Repeated unanswered SYN activity"}]
                    if rule_severity
                    else []
                ),
            },
            "ml": {
                "confidence": classifier_confidence,
                "anomaly_score": anomaly_score,
            },
            "historical_count": historical_count,
            "asset": {"criticality": asset_criticality},
        },
    }
    if stored_score:
        event["risk_score"] = computed["risk_score"]
    return event, computed


_DEFAULT_MITRE = object()


def _assessment(
    event,
    incident_overrides=None,
    investigation=None,
    mitre=_DEFAULT_MITRE,
):
    incident = {
        "incident_id": "inc-1",
        "risk_score": event.get("risk_score"),
        "severity": event["severity"],
        "events": [event],
    }
    if incident_overrides:
        incident.update(incident_overrides)
    return risk_assessment_agent(
        incident,
        investigation if investigation is not None else {"rule_evidence": [{"name": "rule"}]},
        {"attack_type": "PortScan"},
        {"mapping_status": "mapped", "technique_id": "T1046"}
        if mitre is _DEFAULT_MITRE
        else mitre,
    )


def test_high_risk_incident_preserves_detector_score_and_explains_inputs():
    event, expected = _event(
        rule_severity=90,
        classifier_confidence=0.9,
        anomaly_score=0.8,
        historical_count=5,
        asset_criticality=0.9,
        predicted_attack=True,
    )

    result = _assessment(event)

    assert result.risk_score == expected["risk_score"]
    assert result.severity == "HIGH"
    assert result.confidence == 0.9
    assert any("rule severity 90/100" in factor for factor in result.risk_factors)


def test_medium_risk_incident_uses_existing_formula_severity():
    event, expected = _event(
        rule_severity=70,
        classifier_confidence=0.7,
        anomaly_score=0.6,
        historical_count=2,
        asset_criticality=0.7,
        predicted_attack=True,
    )

    result = _assessment(event)

    assert expected["severity"] == "MEDIUM"
    assert result.risk_score == expected["risk_score"]
    assert result.severity == "MEDIUM"


def test_low_risk_incident_uses_existing_formula_severity():
    event, expected = _event()

    result = _assessment(event)

    assert expected["severity"] == "LOW"
    assert result.risk_score == expected["risk_score"]
    assert result.severity == "LOW"


def test_missing_stored_detection_score_recomputes_only_from_complete_inputs():
    event, expected = _event(stored_score=False)

    result = _assessment(event, incident_overrides={"risk_score": None})

    assert result.risk_score == expected["risk_score"]
    assert any("recomputed from complete stored detector inputs" in factor for factor in result.risk_factors)


def test_missing_score_and_incomplete_formula_inputs_do_not_assume_zero():
    result = risk_assessment_agent(
        {"incident_id": "inc-1", "risk_score": None, "events": [{"event_id": "event-1"}]},
        {},
        {"attack_type": "PortScan"},
        None,
    )

    assert result.risk_score is None
    assert result.severity is None
    assert "could not be quantified" in result.assessment_summary
    assert any("No valid stored detection risk score" in factor for factor in result.risk_factors)


def test_missing_investigation_evidence_is_reported_without_erasing_score():
    event, expected = _event()

    result = _assessment(event, investigation={})

    assert result.risk_score == expected["risk_score"]
    assert any("Investigation evidence was unavailable" in factor for factor in result.risk_factors)


def test_missing_mitre_mapping_does_not_increase_or_remove_risk():
    event, expected = _event()

    result = _assessment(event, mitre=None)

    assert result.risk_score == expected["risk_score"]
    assert any("MITRE ATT&CK mapping was unavailable" in factor for factor in result.risk_factors)
    assert not any("increase the risk score" in factor for factor in result.risk_factors)


def test_original_incident_score_is_preserved_when_formula_differs():
    event, computed = _event(
        rule_severity=90,
        classifier_confidence=0.9,
        anomaly_score=0.8,
        historical_count=5,
        asset_criticality=0.9,
        predicted_attack=True,
    )

    result = _assessment(event, incident_overrides={"risk_score": 73, "severity": "HIGH"})

    assert computed["risk_score"] != 73
    assert result.risk_score == 73
    assert result.severity == "HIGH"
    assert any("stored incident score was preserved" in factor for factor in result.risk_factors)


def test_risk_explanation_uses_available_facts_and_separates_confidence():
    event, _ = _event(
        rule_severity=80,
        classifier_confidence=0.91,
        anomaly_score=0.75,
        historical_count=3,
        asset_criticality=0.8,
        predicted_attack=True,
    )

    result = _assessment(event)

    assert "classifier confidence 0.91" in result.risk_factors[1]
    assert result.confidence == 0.91
    assert "Detection confidence was 0.91" in result.assessment_summary
    assert any("Repeated unanswered SYN activity" in factor for factor in result.risk_factors)


def test_invalid_scores_are_reported_not_used_or_clamped():
    result = risk_assessment_agent(
        {
            "incident_id": "inc-1",
            "risk_score": 150,
            "severity": "CRITICAL",
            "events": [{"event_id": "event-1", "risk_score": -2}],
        },
        {},
        {},
        None,
    )

    assert result.risk_score is None
    assert any("incident's stored risk score is invalid" in factor for factor in result.risk_factors)
    assert any("invalid stored risk score" in factor for factor in result.risk_factors)


def test_workflow_passes_assessment_to_response_and_adds_risk_stage(monkeypatch):
    event, expected = _event(
        rule_severity=70,
        classifier_confidence=0.7,
        anomaly_score=0.6,
        historical_count=2,
        asset_criticality=0.7,
        predicted_attack=True,
    )
    incident = {
        "incident_id": "inc-1",
        "source_ip": "10.0.0.1",
        "dest_ip": "192.168.1.1",
        "attack_type": "PortScan",
        "risk_score": event["risk_score"],
        "severity": event["severity"],
        "event_count": 1,
        "events": [event],
    }
    response_received = {}
    saved = {}
    monkeypatch.setattr(workflow, "get_incident", lambda _: incident)
    monkeypatch.setattr(
        workflow,
        "investigation_agent",
        lambda _: {"alert_ids": [event["event_id"]], "rule_evidence": [{"name": "scan"}]},
    )
    monkeypatch.setattr(
        workflow,
        "threat_analysis_agent",
        lambda *_: {"attack_type": "PortScan", "mitre": {}, "alert_ids": [event["event_id"]]},
    )
    monkeypatch.setattr(
        workflow,
        "mitre_attack_agent",
        lambda *_: MitreMappingResult(
            technique_id="T1046", mapping_status="mapped", confidence=0.8
        ),
    )

    def fake_response(current_incident, analysis, mitre, assessment, investigation):
        response_received["assessment"] = assessment
        response_received["mitre"] = mitre
        response_received["investigation"] = investigation
        return {"playbook_id": "PB-SCAN-01", "recommended_actions": ["Monitor"], "status": "PENDING_APPROVAL"}

    monkeypatch.setattr(workflow, "response_agent", fake_response)
    monkeypatch.setattr(workflow, "save_agent_run", lambda run: saved.update(run))
    monkeypatch.setattr(workflow, "save_response_action", lambda action: None)
    monkeypatch.setattr(workflow, "log_audit", lambda *args, **kwargs: None)

    result = workflow.run_investigation_workflow("inc-1")

    assert result["risk_assessment"]["risk_score"] == expected["risk_score"]
    assert response_received["assessment"].risk_score == expected["risk_score"]
    assert result["steps"][3]["name"] == "Risk Assessment Agent"
    assert result["steps"][4]["name"] == "Response Agent"
    assert saved["analysis"]["mitre"] == {}
    assert saved["analysis"]["risk_assessment"]["risk_score"] == expected["risk_score"]
    assert result["recommendation"]["playbook_id"] == "PB-SCAN-01"


def test_existing_workflow_result_fields_remain_available(monkeypatch):
    event, _ = _event()
    incident = {
        "incident_id": "inc-1",
        "source_ip": "10.0.0.1",
        "dest_ip": "192.168.1.1",
        "attack_type": "PortScan",
        "risk_score": event["risk_score"],
        "severity": event["severity"],
        "event_count": 1,
        "events": [event],
    }
    monkeypatch.setattr(workflow, "get_incident", lambda _: incident)
    monkeypatch.setattr(
        workflow,
        "investigation_agent",
        lambda _: {"alert_ids": [event["event_id"]], "rule_evidence": []},
    )
    monkeypatch.setattr(
        workflow,
        "threat_analysis_agent",
        lambda *_: {"attack_type": "PortScan", "mitre": {"technique_id": "T1046"}, "alert_ids": [event["event_id"]]},
    )
    monkeypatch.setattr(
        workflow,
        "mitre_attack_agent",
        lambda *_: MitreMappingResult(technique_id="T1046", mapping_status="mapped"),
    )
    monkeypatch.setattr(
        workflow,
        "response_agent",
        lambda *_: {"playbook_id": "PB-SCAN-01", "recommended_actions": [], "status": "PENDING_APPROVAL"},
    )
    monkeypatch.setattr(workflow, "save_agent_run", lambda run: None)
    monkeypatch.setattr(workflow, "save_response_action", lambda action: None)
    monkeypatch.setattr(workflow, "log_audit", lambda *args, **kwargs: None)

    result = workflow.run_investigation_workflow("inc-1")

    assert {"run_id", "incident_id", "created_at", "investigation", "analysis", "recommendation", "steps", "llm_enabled", "response_action_id"} <= result.keys()
    assert result["analysis"]["mitre"]["technique_id"] == "T1046"
    assert result["recommendation"]["status"] == "PENDING_APPROVAL"
    assert isinstance(result["risk_assessment"], dict)


def test_workflow_risk_agent_error_retains_stored_score_and_continues(monkeypatch):
    event, _ = _event()
    incident = {
        "incident_id": "inc-1",
        "attack_type": "PortScan",
        "risk_score": 42,
        "severity": "MEDIUM",
        "events": [event],
    }
    monkeypatch.setattr(workflow, "get_incident", lambda _: incident)
    monkeypatch.setattr(
        workflow,
        "investigation_agent",
        lambda _: {"alert_ids": [event["event_id"]]},
    )
    monkeypatch.setattr(
        workflow,
        "threat_analysis_agent",
        lambda *_: {"attack_type": "PortScan", "mitre": {}, "alert_ids": [event["event_id"]]},
    )
    monkeypatch.setattr(
        workflow,
        "mitre_attack_agent",
        lambda *_: MitreMappingResult(technique_id="T1046", mapping_status="mapped"),
    )
    monkeypatch.setattr(
        workflow,
        "risk_assessment_agent",
        lambda *_: (_ for _ in ()).throw(RuntimeError("assessment unavailable")),
    )
    monkeypatch.setattr(
        workflow,
        "response_agent",
        lambda *_: {"playbook_id": "PB-SCAN-01", "recommended_actions": [], "status": "PENDING_APPROVAL"},
    )
    monkeypatch.setattr(workflow, "save_agent_run", lambda run: None)
    monkeypatch.setattr(workflow, "save_response_action", lambda action: None)
    monkeypatch.setattr(workflow, "log_audit", lambda *args, **kwargs: None)

    result = workflow.run_investigation_workflow("inc-1")

    assert result["risk_assessment"]["risk_score"] == 42
    assert result["steps"][3]["status"] == "error"
    assert result["steps"][4]["status"] == "complete"
    assert result["errors"] == ["risk_assessment: assessment unavailable"]
