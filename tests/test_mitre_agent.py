import pytest

from src import database
from src.agents.contracts import (
    InvestigationResult,
    MitreMappingResult,
    ThreatAnalysisResult,
)
from src.agents.mitre import mitre_attack_agent
from src.agents import workflow
from src.knowledge_base import get_attack_mapping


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


def test_known_attack_with_valid_evidence_includes_tactic_and_technique_ids():
    result = mitre_attack_agent(
        _investigation(),
        {"attack_type": "PortScan", "evidence_ids": ["ev-1"]},
    )

    assert result.technique_id == "T1046"
    assert result.technique_name == "Network Service Discovery"
    assert result.tactic_name == "Discovery"
    assert result.tactic_id == "TA0007"
    assert result.mapping_status == "mapped"
    assert result.confidence == 0.75


@pytest.mark.parametrize(
    ("attack_type", "expected_tactic_id"),
    [
        ("DDoS", "TA0040"),
        ("PortScan", "TA0007"),
        ("BruteForce", "TA0006"),
        ("Web Attack", "TA0001"),
        ("Bot", "TA0011"),
        ("Infiltration", "TA0010"),
    ],
)
def test_known_attack_catalog_entries_have_valid_tactic_ids(
    attack_type, expected_tactic_id
):
    assert get_attack_mapping(attack_type)["tactic_id"] == expected_tactic_id


def test_legacy_saved_mapping_is_enriched_from_the_current_attack_catalog(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(database, "DATABASE_DIR", tmp_path)
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "legacy-mapping.db")
    database.initialize_database()
    now = "2026-12-10T00:00:00Z"
    with database.get_connection() as connection:
        connection.execute(
            """
            INSERT INTO incidents (
                incident_id, created_at, updated_at, status, risk_score,
                severity, event_count, attack_type
            ) VALUES ('legacy-incident', ?, ?, 'INVESTIGATING', 70, 'HIGH', 1, 'PortScan')
            """,
            (now, now),
        )
    old_mapping = {
        "tactic_id": None,
        "tactic_name": "Discovery",
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "justification": (
            "Evidence alert-1 supports the mapping. The knowledge base does not "
            "provide a tactic ID."
        ),
        "confidence": 0.75,
        "evidence_ids": ["alert-1"],
        "mapping_status": "partially_mapped",
    }
    database.save_agent_run(
        {
            "run_id": "legacy-run",
            "incident_id": "legacy-incident",
            "created_at": now,
            "investigation": {},
            "analysis": {
                "attack_type": "PortScan",
                "mitre_agent": old_mapping,
            },
            "recommendation": {},
            "report": {"mitre_mapping": old_mapping},
        }
    )

    incident = database.get_incident("legacy-incident")

    assert incident["agent_runs"][0]["analysis"]["mitre_agent"]["tactic_id"] == "TA0007"
    assert incident["agent_runs"][0]["report"]["mitre_mapping"]["tactic_id"] == "TA0007"


def test_unknown_attack_type_returns_unknown_mapping():
    result = mitre_attack_agent(
        _investigation(),
        {"attack_type": "UnlistedAttack"},
    )

    assert result.mapping_status == "unknown"
    assert result.tactic_id is None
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
