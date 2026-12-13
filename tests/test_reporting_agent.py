import json
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from src import database
from src.agents import workflow
from src.agents.contracts import (
    IncidentReport,
    MitreMappingResult,
    ResponseRecommendation,
    RiskAssessmentResult,
)
from src.agents.reporting_agent import (
    refresh_report_approval_history,
    reporting_agent,
    render_report_markdown,
)
from src.main import app


_DEFAULT = object()


def _report_inputs(
    *,
    investigation=_DEFAULT,
    threat_analysis=_DEFAULT,
    mitre_mapping=_DEFAULT,
    risk_assessment=_DEFAULT,
    response=_DEFAULT,
    incident=_DEFAULT,
):
    now = datetime.now(timezone.utc).isoformat()
    if incident is _DEFAULT:
        incident = {
            "incident_id": "incident-report-test",
            "created_at": now,
            "updated_at": now,
            "status": "INVESTIGATING",
            "source_ip": "192.0.2.10",
            "dest_ip": "198.51.100.20",
            "attack_type": "DDoS",
            "risk_score": 91,
            "severity": "CRITICAL",
            "event_count": 1,
            "events": [
                {
                    "event_id": "event-report-1",
                    "timestamp": now,
                    "prediction": "ATTACK",
                    "attack_type": "DDoS",
                    "risk_score": 91,
                    "severity": "CRITICAL",
                    "dest_port": 443,
                }
            ],
        }
    if investigation is _DEFAULT:
        investigation = {
            "source_ip": "192.0.2.10",
            "dest_ip": "198.51.100.20",
            "summary": "Repeated high-volume requests were recorded.",
            "alert_ids": ["event-report-1"],
            "rule_evidence": [{"name": "High request volume"}],
            "evidence": [
                {
                    "evidence_id": "evidence-1",
                    "evidence_type": "network-flow",
                    "description": "Elevated request rate",
                    "source": "IDS",
                    "timestamp": now,
                }
            ],
        }
    if threat_analysis is _DEFAULT:
        threat_analysis = {
            "attack_type": "DDoS",
            "narrative": "The detector classified the observed event as DDoS.",
            "evidence_ids": ["event-report-1"],
        }
    if mitre_mapping is _DEFAULT:
        mitre_mapping = MitreMappingResult(
            tactic_name="Impact",
            technique_id="T1498",
            technique_name="Network Denial of Service",
            mapping_status="partially_mapped",
            evidence_ids=["event-report-1"],
        )
    if risk_assessment is _DEFAULT:
        risk_assessment = RiskAssessmentResult(
            risk_score=91,
            severity="CRITICAL",
            risk_factors=["The stored detection score was 91/100 (CRITICAL)."],
        )
    if response is _DEFAULT:
        response = {
            "incident_id": incident["incident_id"],
            "playbook_id": "PB-DDOS-01",
            "recommended_actions": ["Rate-limit after analyst approval."],
            "requires_approval": True,
            "status": "PENDING_APPROVAL",
            "execution_status": "NOT_EXECUTED",
            "response_action_id": "action-report-1",
            "created_at": now,
            "workflow_metadata": {
                "approval_status": "PENDING_APPROVAL",
                "execution_status": "NOT_EXECUTED",
            },
        }
    return (
        incident,
        investigation,
        threat_analysis,
        mitre_mapping,
        risk_assessment,
        response,
    )


def _create_report(**kwargs):
    return reporting_agent(*_report_inputs(**kwargs))


def test_complete_report_includes_previous_agent_outputs_and_incident_details():
    report = _create_report()

    assert report.incident_id == "incident-report-test"
    assert report.report_id
    assert report.generated_at
    assert report.incident_information["source_ip"] == "192.0.2.10"
    assert report.incident_information["destination_ip"] == "198.51.100.20"
    assert report.detection_details["risk_score"] == 91
    assert report.attack_details.attack_type == "DDoS"
    assert report.mitre_mapping.technique_id == "T1498"
    assert report.risk_assessment.risk_factors
    assert report.response_details.playbook_id == "PB-DDOS-01"
    assert report.evidence_references == ["event-report-1", "evidence-1"]
    assert report.human_approval_history[0]["status"] == "PENDING_APPROVAL"


def test_missing_investigation_evidence_is_reported_without_inventing_references():
    report = _create_report(investigation={})

    assert report.evidence_references == ["event-report-1"]
    assert report.investigation_findings["summary"] == "Investigation findings unavailable."
    assert report.incident_information["source_ip"] == "192.0.2.10"


def test_unknown_attack_classification_is_explicit():
    report = _create_report(
        incident={"incident_id": "unknown-attack", "events": []},
        threat_analysis={"attack_type": None},
    )

    assert report.detection_details["attack_type"] == "Unavailable"
    assert "classification is Unknown" in report.executive_summary


def test_missing_mitre_mapping_remains_unmapped():
    report = _create_report(mitre_mapping=None)

    assert report.mitre_mapping is None


def test_unknown_mitre_mapping_is_preserved_as_unknown():
    report = _create_report(mitre_mapping=MitreMappingResult(mapping_status="unknown"))

    assert report.mitre_mapping.mapping_status == "unknown"
    assert report.mitre_mapping.technique_id is None


def test_missing_risk_score_does_not_replace_original_with_zero():
    incident, investigation, threat, mitre, _, response = _report_inputs()
    report = reporting_agent(
        incident,
        investigation,
        threat,
        mitre,
        RiskAssessmentResult(),
        response,
    )

    assert report.risk_assessment.risk_score is None
    assert report.detection_details["risk_score"] == 91


def test_missing_response_recommendation_is_explicit():
    report = _create_report(response=None)

    assert report.response_details is None
    assert report.human_approval_history == []
    assert report.recommendations == []
    assert "No response recommendation is available." in report.executive_summary


@pytest.mark.parametrize(
    ("status", "expected_recommendation"),
    [
        ("PENDING_APPROVAL", "awaiting an analyst decision"),
        ("APPROVED", "approved but remains unexecuted"),
        ("REJECTED", "rejected and was not executed"),
    ],
)
def test_approval_states_are_reported_without_claiming_execution(
    status, expected_recommendation
):
    inputs = list(_report_inputs())
    inputs[-1] = {
        **inputs[-1],
        "status": status,
        "workflow_metadata": {
            "decision": status if status != "PENDING_APPROVAL" else None,
            "decided_by": "analyst-1" if status != "PENDING_APPROVAL" else None,
            "decided_at": (
                datetime.now(timezone.utc).isoformat()
                if status != "PENDING_APPROVAL"
                else None
            ),
        },
    }
    report = reporting_agent(*inputs)

    assert report.response_details.status == status
    assert report.response_details.execution_status == "NOT_EXECUTED"
    assert any(expected_recommendation in item for item in report.recommendations)
    if status != "PENDING_APPROVAL":
        assert report.human_approval_history[0]["decided_by"] == "analyst-1"
        assert "No response action was executed." in report.executive_summary


def test_missing_timestamps_are_not_added_to_timeline():
    report = _create_report(
        incident={
            "incident_id": "no-times",
            "events": [{"event_id": "event-no-time", "prediction": "ATTACK"}],
        },
        investigation={
            "evidence": [
                {
                    "evidence_id": "evidence-no-time",
                    "evidence_type": "network-flow",
                    "description": "Available record without time",
                }
            ]
        },
        response={"status": "RECOMMENDED", "recommended_actions": []},
    )

    assert all(item.get("timestamp") for item in report.incident_timeline)
    assert not any(item["event"] == "Detection event" for item in report.incident_timeline)
    assert not any(
        item["event"] == "Investigation evidence"
        for item in report.incident_timeline
    )


def test_timeline_orders_actual_incident_and_investigation_timestamps():
    report = _create_report(
        incident={
            "incident_id": "chronology-test",
            "created_at": "2026-12-10T09:00:00+00:00",
            "events": [
                {
                    "event_id": "event-later",
                    "timestamp": "2026-12-10T11:00:00+00:00",
                    "prediction": "ATTACK",
                },
                {
                    "event_id": "event-earlier",
                    "timestamp": "2026-12-10T10:00:00+00:00",
                    "prediction": "ATTACK",
                },
            ],
        },
        investigation={
            "related_connections": [
                {
                    "event_id": "related-flow",
                    "timestamp": "2026-12-10T09:30:00+00:00",
                }
            ]
        },
    )

    timestamps = [
        datetime.fromisoformat(item["timestamp"])
        for item in report.incident_timeline
    ]
    assert timestamps == sorted(timestamps)
    assert any(item["event"] == "Related network connection" for item in report.incident_timeline)


def test_report_json_round_trip_and_serialization():
    report = _create_report()
    encoded = json.dumps(report.to_dict())
    restored = IncidentReport.from_dict(json.loads(encoded))

    assert restored == report


def test_markdown_contains_all_required_report_sections():
    markdown = render_report_markdown(_create_report())

    for section in (
        "A. Executive Summary",
        "B. Incident Information",
        "C. Detection Details",
        "D. Investigation Findings",
        "E. Threat Analysis",
        "F. MITRE ATT&CK Mapping",
        "G. Risk Assessment",
        "H. Response Recommendations",
        "I. Human Approval History",
        "J. Evidence and Timeline",
        "K. Analyst Recommendations",
    ):
        assert section in markdown
    assert "```json" not in markdown
    assert "**Attack Type:** DDoS" in markdown
    assert "No response action was executed." in markdown


def _workflow_setup(monkeypatch, *, reporting_error=False):
    incident, investigation, threat, mitre, risk, _response = _report_inputs()
    incident["events"] = [{"event_id": "event-report-1"}]
    saved = {}
    monkeypatch.setattr(workflow, "get_incident", lambda _: incident)
    monkeypatch.setattr(workflow, "investigation_agent", lambda _: investigation)
    monkeypatch.setattr(workflow, "threat_analysis_agent", lambda *_: threat)
    monkeypatch.setattr(workflow, "mitre_attack_agent", lambda *_: mitre)
    monkeypatch.setattr(workflow, "risk_assessment_agent", lambda *_: risk)
    monkeypatch.setattr(
        workflow,
        "response_agent",
        lambda *_: ResponseRecommendation(
            incident_id=incident["incident_id"],
            playbook_id="PB-DDOS-01",
            recommended_actions=["Rate-limit after analyst approval."],
            requires_approval=True,
            status="PENDING_APPROVAL",
            disruptive=True,
        ),
    )
    if reporting_error:
        monkeypatch.setattr(
            workflow,
            "reporting_agent",
            lambda *_: (_ for _ in ()).throw(RuntimeError("report unavailable")),
        )
    monkeypatch.setattr(workflow, "save_agent_run", lambda run: saved.update(run=run))
    monkeypatch.setattr(workflow, "save_response_action", lambda _: None)
    monkeypatch.setattr(workflow, "log_audit", lambda *_args, **_kwargs: None)
    return incident, saved


def test_workflow_runs_reporting_stage_and_returns_context(monkeypatch):
    incident, saved = _workflow_setup(monkeypatch)

    result = workflow.run_investigation_workflow(incident["incident_id"])

    assert result["report"]["incident_id"] == incident["incident_id"]
    assert result["context"]["report"]["report_id"] == result["report"]["report_id"]
    assert result["steps"][-1] == {
        "step": 6,
        "name": "Reporting Agent",
        "status": "complete",
    }
    assert saved["run"]["report"] == result["report"]
    assert result["recommendation"]["step"] == 5


def test_reporting_failure_does_not_crash_workflow(monkeypatch):
    incident, _ = _workflow_setup(monkeypatch, reporting_error=True)

    result = workflow.run_investigation_workflow(incident["incident_id"])

    assert result["report"] is None
    assert result["steps"][-1]["status"] == "error"
    assert any(error.startswith("reporting:") for error in result["errors"])


def test_report_api_reads_persisted_json_and_markdown_download(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(database, "DATABASE_DIR", tmp_path)
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "report-test.db")
    database.initialize_database()
    report = _create_report()
    now = datetime.now(timezone.utc).isoformat()
    with database.get_connection() as connection:
        connection.execute(
            """
            INSERT INTO incidents (
                incident_id, created_at, updated_at, status, risk_score,
                severity, event_count
            ) VALUES (?, ?, ?, 'INVESTIGATING', 91, 'CRITICAL', 1)
            """,
            (report.incident_id, now, now),
        )
    database.save_agent_run(
        {
            "run_id": "run-report-1",
            "incident_id": report.incident_id,
            "created_at": now,
            "investigation": {},
            "analysis": {"attack_type": "DDoS"},
            "recommendation": {},
            "report": report.to_dict(),
        }
    )
    database.save_response_action(
        {
            "action_id": "action-report-1",
            "incident_id": report.incident_id,
            "created_at": now,
            "playbook_id": "PB-DDOS-01",
            "actions": ["Rate-limit after analyst approval."],
            "status": "PENDING_APPROVAL",
        }
    )

    with TestClient(app) as client:
        structured = client.get(f"/reports/{report.incident_id}")
        markdown = client.get(f"/reports/{report.incident_id}/download")

    assert structured.status_code == 200
    assert structured.json()["report_id"] == report.report_id
    assert markdown.status_code == 200
    assert markdown.headers["content-type"].startswith("text/markdown")
    assert f'{report.incident_id}-report.md' in markdown.headers["content-disposition"]
    assert "# Incident Report:" in markdown.text


@pytest.mark.parametrize(
    ("decision_value", "expected_incident_status"),
    [("APPROVED", "INVESTIGATING"), ("REJECTED", "OPEN")],
)
def test_report_api_refreshes_approval_and_markdown_from_persisted_state(
    tmp_path,
    monkeypatch,
    decision_value,
    expected_incident_status,
):
    monkeypatch.setattr(database, "DATABASE_DIR", tmp_path)
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "report-approval-test.db")
    database.initialize_database()
    report = _create_report()
    now = datetime.now(timezone.utc).isoformat()
    with database.get_connection() as connection:
        connection.execute(
            """
            INSERT INTO incidents (
                incident_id, created_at, updated_at, status, risk_score,
                severity, event_count
            ) VALUES (?, ?, ?, 'INVESTIGATING', 91, 'CRITICAL', 1)
            """,
            (report.incident_id, now, now),
        )
    database.save_agent_run(
        {
            "run_id": "run-approval-report",
            "incident_id": report.incident_id,
            "created_at": now,
            "investigation": {},
            "analysis": {},
            "recommendation": {},
            "report": report.to_dict(),
        }
    )
    assert report.response_details.status == "PENDING_APPROVAL"
    database.save_response_action(
        {
            "action_id": "action-report-1",
            "incident_id": report.incident_id,
            "created_at": now,
            "playbook_id": "PB-DDOS-01",
            "actions": ["Rate-limit after analyst approval."],
            "status": "PENDING_APPROVAL",
        }
    )

    with TestClient(app) as client:
        decision = client.post(
            "/responses/action-report-1/decide",
            json={"decision": decision_value, "analyst": "analyst-report"},
        )
        response = client.get(f"/reports/{report.incident_id}")
        markdown = client.get(f"/reports/{report.incident_id}/download")

    assert decision.status_code == 200
    assert decision.json()["status"] == expected_incident_status
    refreshed = response.json()
    assert refreshed["incident_information"]["status"] == expected_incident_status
    assert refreshed["response_details"]["status"] == decision_value
    expected_execution_status = (
        "SIMULATED" if decision_value == "APPROVED" else "NOT_EXECUTED"
    )
    assert (
        refreshed["response_details"]["execution_status"]
        == expected_execution_status
    )
    assert f"status is {decision_value}" in refreshed["executive_summary"]
    if decision_value == "APPROVED":
        assert "simulated in demo mode" in refreshed["executive_summary"]
        assert "no system changes were made" in refreshed["executive_summary"]
    else:
        assert "No response action was executed." in refreshed["executive_summary"]
    assert refreshed["human_approval_history"][0]["audit_recorded"] is True
    assert refreshed["human_approval_history"][0]["status"] == decision_value
    assert refreshed["human_approval_history"][0]["decision"] == decision_value
    if decision_value == "APPROVED":
        assert refreshed["human_approval_history"][0]["simulation_result"]["mode"] == "SIMULATION_ONLY"
    assert any(
        item["event"] == "Human approval decision recorded"
        for item in refreshed["incident_timeline"]
    )
    if decision_value == "APPROVED":
        assert any(
            item["event"] == "Approved response simulated"
            for item in refreshed["incident_timeline"]
        )
    assert markdown.status_code == 200
    assert f"**Status:** {decision_value}" in markdown.text
    assert f"**Execution Status:** {expected_execution_status}" in markdown.text
    assert f"status is {decision_value}" in markdown.text
    assert "**Status At Generation:** PENDING_APPROVAL" in markdown.text
    assert decision_value == "APPROVED" or (
        "rejected and was not executed." in markdown.text
    )


def test_report_refresh_preserves_rejected_state_without_execution():
    report = _create_report()
    report = refresh_report_approval_history(
        report,
        [
            {
                "action_id": "action-report-1",
                "created_at": datetime.now(timezone.utc).isoformat(),
                "status": "REJECTED",
                "decided_by": "analyst-2",
                "decided_at": datetime.now(timezone.utc).isoformat(),
            }
        ],
        [
            {
                "entity_type": "response_action",
                "entity_id": "action-report-1",
                "action": "response.rejected",
            }
        ],
    )

    assert report.response_details.status == "REJECTED"
    assert report.response_details.execution_status == "NOT_EXECUTED"
    assert report.human_approval_history[0]["decision"] == "REJECTED"
    assert "Rate-limit after analyst approval." not in report.recommendations


def test_report_refresh_updates_lifecycle_without_marking_approved_as_executed():
    report = _create_report()
    refreshed = refresh_report_approval_history(
        report,
        [
            {
                "action_id": "action-report-1",
                "created_at": datetime.now(timezone.utc).isoformat(),
                "status": "APPROVED",
                "decided_by": "analyst-1",
                "decided_at": datetime.now(timezone.utc).isoformat(),
            }
        ],
        [],
        current_incident_status="INVESTIGATING",
    )

    assert report.incident_information["status"] == "INVESTIGATING"
    assert refreshed.incident_information["status"] == "INVESTIGATING"
    assert refreshed.response_details.status == "APPROVED"
    assert refreshed.response_details.execution_status == "NOT_EXECUTED"


def test_report_refresh_labels_legacy_recommendation_status_as_generation_time():
    report_data = _create_report().to_dict()
    recommendation_entry = next(
        entry
        for entry in report_data["incident_timeline"]
        if entry["event"] == "Response recommendation generated"
    )
    details = recommendation_entry["details"]
    details["status"] = details.pop("status_at_generation")
    legacy_report = IncidentReport.from_dict(report_data)

    refreshed = refresh_report_approval_history(legacy_report, [], [])

    updated_entry = next(
        entry
        for entry in refreshed.incident_timeline
        if entry["event"] == "Response recommendation generated"
    )
    assert updated_entry["details"]["status_at_generation"] == "PENDING_APPROVAL"
    assert "status" not in updated_entry["details"]


def test_report_refresh_deduplicates_legacy_timeline_event_representations():
    timestamp = "2026-12-10T08:00:00+00:00"
    report = _create_report(
        investigation={
            "previous_alerts": [
                {"event_id": "prior-1", "timestamp": timestamp}
            ],
            "ip_history": [
                {"event_id": "prior-1", "timestamp": timestamp}
            ],
        }
    )
    report.incident_timeline.append(
        {
            "timestamp": timestamp,
            "event": "Related historical event",
            "details": {"event_id": "prior-1"},
        }
    )

    refreshed = refresh_report_approval_history(report, [], [])
    entries = [
        item
        for item in refreshed.incident_timeline
        if item.get("details", {}).get("event_id") == "prior-1"
    ]

    assert len(entries) == 1
    assert entries[0]["event"] == "Prior detection alert"
