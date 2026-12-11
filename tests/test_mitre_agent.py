import pytest

from src.agents.contracts import (
    InvestigationResult,
    MitreMappingResult,
    ThreatAnalysisResult,
)
from src.agents.mitre import mitre_attack_agent
from src.agents import workflow


def _investigation(**overrides):
    payload = {
        "incident_id": "inc-1",
        "evidence": [
            {
                "evidence_id": "ev-1",
                "evidence_type": "rule",
                "description": "Repeated SYN activity",
                "source": "rule-engine",
                "timestamp": "2026-12-10T00:00:00Z",
            }
        ],
        "related_alert_ids": ["alert-1"],
    }
    payload.update(overrides)
    return payload


def test_known_attack_with_valid_evidence_is_mapped_without_inventing_tactic_id():
    result = mitre_attack_agent(
        _investigation(),
        {"attack_type": "PortScan", "evidence_ids": ["ev-1"]},
    )

    assert result.technique_id == "T1046"
    assert result.technique_name == "Network Service Discovery"
    assert result.tactic_name == "Discovery"
    assert result.tactic_id is None
    assert result.mapping_status == "partially_mapped"
    assert result.confidence == 0.75


def test_unknown_attack_type_returns_unknown_mapping():
    result = mitre_attack_agent(
        _investigation(),
        {"attack_type": "UnlistedAttack"},
    )

    assert result.mapping_status == "unknown"
    assert result.technique_id is None
    assert result.confidence == 0.0


def test_missing_investigation_evidence_returns_unknown_mapping():
    result = mitre_attack_agent(
        {"incident_id": "inc-1"},
        {"attack_type": "PortScan"},
    )

    assert result.mapping_status == "unknown"
    assert result.technique_id is None
    assert result.evidence_ids == []


def test_missing_mitre_mapping_returns_unknown_mapping():
    result = mitre_attack_agent(
        _investigation(),
        {"attack_type": None},
    )

    assert result.mapping_status == "unknown"
    assert result.justification.startswith("No ATT&CK mapping was assigned")


def test_evidence_reference_preservation_and_contract_serialization():
    result = mitre_attack_agent(
        InvestigationResult.from_dict(_investigation()),
        ThreatAnalysisResult(attack_type="PortScan", evidence_ids=["ev-2"]),
    )

    assert result.evidence_ids == ["alert-1", "ev-2", "ev-1"]
    serialized = result.to_dict()
    restored = MitreMappingResult.from_dict(serialized)
    assert restored == result


def test_workflow_adds_mitre_stage_and_preserves_legacy_mitre_lookup(monkeypatch):
    incident = {
        "incident_id": "inc-1",
        "source_ip": "10.0.0.1",
        "dest_ip": "192.168.1.1",
        "attack_type": "PortScan",
        "risk_score": 70,
        "severity": "HIGH",
        "event_count": 1,
        "events": [
            {
                "event_id": "alert-1",
                "asset_id": "web-01",
                "dest_port": 443,
                "rule_hits": [{"name": "scan"}],
            }
        ],
    }
    saved = {}
    monkeypatch.setattr(workflow, "get_incident", lambda _: incident)
    monkeypatch.setattr(workflow, "save_agent_run", lambda run: saved.update(run))
    monkeypatch.setattr(workflow, "save_response_action", lambda action: None)
    monkeypatch.setattr(workflow, "log_audit", lambda *args, **kwargs: None)

    result = workflow.run_investigation_workflow("inc-1")

    assert result["mitre_mapping"]["technique_id"] == "T1046"
    assert result["steps"][2]["name"] == "MITRE ATT&CK Agent"
    assert result["steps"][3]["name"] == "Risk Assessment Agent"
    assert result["steps"][4]["name"] == "Response Agent"
    assert result["analysis"]["mitre"]["technique_id"] == "T1046"
    assert result["analysis"]["evidence_ids"] == ["alert-1"]
    assert result["report"]["attack_details"]["evidence_ids"] == ["alert-1"]
    assert result["report"]["attack_details"]["confidence"] is None
    assert (
        result["context"]["report"]["attack_details"]["evidence_ids"]
        == ["alert-1"]
    )
    assert saved["analysis"]["mitre_agent"]["technique_id"] == "T1046"


def test_workflow_records_mitre_errors_without_aborting(monkeypatch):
    incident = {
        "incident_id": "inc-1",
        "source_ip": "10.0.0.1",
        "dest_ip": "192.168.1.1",
        "attack_type": "PortScan",
        "risk_score": 70,
        "severity": "HIGH",
        "event_count": 1,
        "events": [{"event_id": "alert-1"}],
    }
    monkeypatch.setattr(workflow, "get_incident", lambda _: incident)
    monkeypatch.setattr(
        workflow,
        "mitre_attack_agent",
        lambda *_: (_ for _ in ()).throw(RuntimeError("mapping unavailable")),
    )
    monkeypatch.setattr(workflow, "save_agent_run", lambda run: None)
    monkeypatch.setattr(workflow, "save_response_action", lambda action: None)
    monkeypatch.setattr(workflow, "log_audit", lambda *args, **kwargs: None)

    result = workflow.run_investigation_workflow("inc-1")

    assert result["errors"] == ["mitre: mapping unavailable"]
    assert result["mitre_mapping"]["mapping_status"] == "unknown"
    assert result["response_action_id"]
