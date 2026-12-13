from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from src import database
from src.agents import workflow
from src.agents.contracts import (
    MitreMappingResult,
    ResponseRecommendation,
    RiskAssessmentResult,
)
from src.main import app


def _inputs(
    severity="LOW",
    risk_score=15,
    attack_type="PortScan",
    mitre=None,
):
    incident = {
        "incident_id": "incident-response-test",
        "attack_type": attack_type,
        "risk_score": risk_score,
        "severity": severity,
    }
    analysis = {
        "attack_type": attack_type,
        "alert_ids": ["alert-1"],
        "mitre": {"technique_id": "T1046"} if mitre is None else {},
    }
    mapping = (
        MitreMappingResult(
            tactic_name="Discovery",
            technique_id="T1046",
            technique_name="Network Service Discovery",
            mapping_status="partially_mapped",
        )
        if mitre is None
        else mitre
    )
    risk = RiskAssessmentResult(risk_score=risk_score, severity=severity)
    investigation = {
        "alert_ids": ["alert-1"],
        "rule_evidence": [{"name": "Repeated unanswered SYN activity"}],
        "summary": "Observed scan-like flow evidence.",
    }
    return incident, analysis, mapping, risk, investigation


def _recommendation(severity, risk_score, attack_type="PortScan", **kwargs):
    incident, analysis, mapping, risk, investigation = _inputs(
        severity, risk_score, attack_type, kwargs.get("mitre")
    )
    if kwargs.get("missing_risk"):
        risk = RiskAssessmentResult()
        incident["risk_score"] = None
        incident["severity"] = None
    return workflow.response_agent(
        incident,
        analysis,
        mapping,
        risk,
        investigation,
    )


def test_low_risk_recommends_non_disruptive_logging_and_monitoring():
    result = _recommendation("LOW", 15, attack_type=None)

    assert result.risk_level == "LOW"
    assert result.playbook_id == "PB-GEN-01"
    assert any("monitor" in action.casefold() for action in result.recommended_actions)
    assert any("audit trail" in action.casefold() for action in result.recommended_actions)
    assert not result.disruptive_actions
    assert result.status == "RECOMMENDED"


def test_medium_risk_adds_investigation_monitoring_and_analyst_notification():
    result = _recommendation("MEDIUM", 45)

    assert result.risk_level == "MEDIUM"
    assert any("increase monitoring" in action.casefold() for action in result.recommended_actions)
    assert any("investigate" in action.casefold() for action in result.recommended_actions)
    assert any("notify the security analyst" in action.casefold() for action in result.recommended_actions)
    assert not result.disruptive_actions


def test_high_risk_recommends_containment_only_with_approval():
    result = _recommendation("HIGH", 70, attack_type="DDoS")

    assert result.playbook_id == "PB-DDOS-01"
    assert result.disruptive_actions
    assert result.requires_approval is True
    assert result.status == "PENDING_APPROVAL"
    assert result.execution_status == "NOT_EXECUTED"


def test_critical_risk_adds_urgent_containment_and_priority_notification():
    result = _recommendation("CRITICAL", 90, attack_type="DDoS")

    assert result.risk_level == "CRITICAL"
    assert result.requires_approval is True
    assert result.status == "PENDING_APPROVAL"
    assert any("high-priority incident notification" in action.casefold() for action in result.recommended_actions)
    assert any(
        "block" in action.casefold() or "rate-limit" in action.casefold()
        for action in result.disruptive_actions
    )


def test_unknown_attack_uses_default_playbook():
    result = _recommendation("MEDIUM", 45, attack_type="UnlistedThreat")

    assert result.playbook_id == "PB-GEN-01"
    assert result.recommended_actions
    assert result.risk_level == "MEDIUM"


def test_missing_mitre_mapping_is_explicit_and_does_not_stop_recommendations():
    result = _recommendation(
        "HIGH",
        70,
        attack_type="PortScan",
        mitre=MitreMappingResult(mapping_status="unknown"),
    )

    assert result.playbook_id == "PB-SCAN-01"
    assert result.status == "PENDING_APPROVAL"
    assert all(
        "no MITRE technique mapping is available" in item["rationale"]
        for item in result.action_rationales
    )


def test_missing_risk_score_never_gets_assumed_or_escalated():
    result = _recommendation("LOW", 15, missing_risk=True)

    assert result.risk_level is None
    assert result.recommended_actions
    assert not result.disruptive_actions
    assert all("risk score unavailable" in item["rationale"] for item in result.action_rationales)


def test_attack_category_selects_existing_playbook():
    result = _recommendation("HIGH", 70, attack_type="SSH-Patator")

    assert result.playbook_id == "PB-BF-01"


def test_disruptive_actions_are_marked_and_pending_approval():
    result = _recommendation("HIGH", 70, attack_type="DDoS")

    assert result.disruptive is True
    assert result.requires_approval is True
    assert result.status == "PENDING_APPROVAL"
    assert result.disruptive_actions
    assert all(
        "explicit human approval" in item["rationale"]
        for item in result.action_rationales
        if item["action"] in result.disruptive_actions
    )


def test_response_agent_never_executes_or_claims_execution(monkeypatch):
    def forbidden_llm(*_args, **_kwargs):
        raise AssertionError("Response Agent must not execute external actions.")

    monkeypatch.setattr(workflow, "complete", forbidden_llm)
    result = _recommendation("CRITICAL", 95, attack_type="Infiltration")

    assert isinstance(result, ResponseRecommendation)
    assert result.execution_status == "NOT_EXECUTED"
    assert "No network, host, or account action was executed." in result.rationale
    assert result.status == "PENDING_APPROVAL"


def test_response_contract_serializes_structured_action_rationales():
    result = _recommendation("HIGH", 70)

    serialized = result.to_dict()
    restored = ResponseRecommendation.from_dict(serialized)

    assert restored == result
    assert len(restored.action_rationales) == len(restored.recommended_actions)
    assert restored.execution_status == "NOT_EXECUTED"


def test_workflow_passes_all_stage_outputs_and_preserves_response_fields(monkeypatch):
    incident, analysis, mapping, risk, investigation = _inputs("HIGH", 70)
    incident["events"] = [{"event_id": "alert-1"}]
    captured = {}
    monkeypatch.setattr(workflow, "get_incident", lambda _: incident)
    monkeypatch.setattr(workflow, "investigation_agent", lambda _: investigation)
    monkeypatch.setattr(workflow, "threat_analysis_agent", lambda *_: analysis)
    monkeypatch.setattr(workflow, "mitre_attack_agent", lambda *_: mapping)
    monkeypatch.setattr(workflow, "risk_assessment_agent", lambda *_: risk)

    def fake_response(current_incident, threat, mitre, assessment, evidence):
        captured.update(
            incident=current_incident,
            threat=threat,
            mitre=mitre,
            assessment=assessment,
            evidence=evidence,
        )
        return ResponseRecommendation(
            incident_id=current_incident["incident_id"],
            playbook_id="PB-DDOS-01",
            recommended_actions=["Rate-limit after analyst approval."],
            requires_approval=True,
            status="PENDING_APPROVAL",
            disruptive=True,
        )

    monkeypatch.setattr(workflow, "response_agent", fake_response)
    monkeypatch.setattr(workflow, "save_agent_run", lambda run: None)
    monkeypatch.setattr(workflow, "save_response_action", lambda action: None)
    monkeypatch.setattr(workflow, "log_audit", lambda *args, **kwargs: None)

    result = workflow.run_investigation_workflow(incident["incident_id"])

    assert captured == {
        "incident": incident,
        "threat": analysis,
        "mitre": mapping,
        "assessment": risk,
        "evidence": investigation,
    }
    assert result["recommendation"]["playbook_id"] == "PB-DDOS-01"
    assert result["recommendation"]["status"] == "PENDING_APPROVAL"
    assert result["recommendation"]["execution_status"] == "NOT_EXECUTED"
    assert result["recommendation"]["response_action_id"] == result["response_action_id"]
    assert result["steps"][4]["approval_status"] == "PENDING_APPROVAL"


@pytest.mark.parametrize(
    ("decision", "expected_incident_status"),
    [("APPROVED", "INVESTIGATING"), ("REJECTED", "OPEN")],
)
def test_approval_api_preserves_decision_metadata_without_claiming_containment(
    tmp_path,
    monkeypatch,
    decision,
    expected_incident_status,
):
    monkeypatch.setattr(database, "DATABASE_DIR", tmp_path)
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "response-test.db")
    database.initialize_database()

    now = datetime.now(timezone.utc).isoformat()
    action_id = f"action-{decision.lower()}"
    with database.get_connection() as connection:
        connection.execute(
            """
            INSERT INTO incidents (
                incident_id, created_at, updated_at, status, risk_score,
                severity, event_count
            ) VALUES (?, ?, ?, 'OPEN', 70, 'HIGH', 1)
            """,
            ("incident-approval-test", now, now),
        )
    database.save_agent_run(
        {
            "run_id": f"run-{decision.lower()}",
            "incident_id": "incident-approval-test",
            "created_at": now,
            "investigation": {},
            "analysis": {},
            "recommendation": {
                "response_action_id": action_id,
                "status": "PENDING_APPROVAL",
                "workflow_metadata": {
                    "approval_status": "PENDING_APPROVAL",
                    "execution_status": "NOT_EXECUTED",
                },
            },
        }
    )
    database.save_response_action(
        {
            "action_id": action_id,
            "incident_id": "incident-approval-test",
            "created_at": now,
            "playbook_id": "PB-DDOS-01",
            "actions": ["Rate-limit after approval."],
            "status": "PENDING_APPROVAL",
        }
    )

    with TestClient(app) as client:
        response = client.post(
            f"/responses/{action_id}/decide",
            json={"decision": decision, "analyst": "test-analyst"},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == expected_incident_status
    assert body["status"] != "CONTAINED"
    action = body["response_actions"][0]
    assert action["status"] == decision
    assert action["decided_by"] == "test-analyst"
    assert action["decided_at"]
    recommendation = body["agent_runs"][0]["recommendation"]
    metadata = recommendation["workflow_metadata"]
    assert recommendation["status"] == decision
    assert metadata["decision"] == decision
    assert metadata["decided_by"] == "test-analyst"
    assert metadata["decided_at"] == action["decided_at"]
    expected_execution_status = (
        "SIMULATED" if decision == "APPROVED" else "NOT_EXECUTED"
    )
    assert recommendation["execution_status"] == expected_execution_status
    assert metadata["execution_status"] == expected_execution_status
    audit = database.get_audit_log()
    assert any(
        entry["actor"] == "test-analyst"
        and entry["action"] == f"response.{decision.lower()}"
        for entry in audit
    )
    if decision == "APPROVED":
        simulation = recommendation["simulation_result"]
        assert simulation["mode"] == "SIMULATION_ONLY"
        assert simulation["actions"] == [
            {"description": "Rate-limit after approval.", "status": "SIMULATED"}
        ]
        assert "No firewall, host, or account systems were changed." in simulation["message"]
        assert any(
            entry["action"] == "response.simulated"
            and entry["details"]["simulation_result"] == simulation
            for entry in audit
        )
    else:
        assert recommendation["simulation_result"] is None
