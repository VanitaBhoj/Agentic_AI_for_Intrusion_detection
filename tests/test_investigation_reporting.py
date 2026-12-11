import json
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from src import database
from src.agents import workflow
from src.agents.reporting_agent import reporting_agent
from src.main import app


def _insert_event(connection, event_id, timestamp, source_ip, dest_ip, evidence=None):
    connection.execute(
        """
        INSERT INTO detection_events (
            event_id, timestamp, source_ip, dest_ip, prediction, binary_label,
            confidence, anomaly_score, risk_score, severity, evidence
        ) VALUES (?, ?, ?, ?, 'ATTACK', 1, 0.9, 0.8, 70, 'HIGH', ?)
        """,
        (
            event_id,
            timestamp,
            source_ip,
            dest_ip,
            json.dumps(evidence or {}),
        ),
    )


def test_previous_alert_query_excludes_current_incident_events(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_DIR", tmp_path)
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "investigation.db")
    database.initialize_database()
    now = datetime.now(timezone.utc)
    with database.get_connection() as connection:
        _insert_event(
            connection,
            "current-1",
            now.isoformat(),
            "192.0.2.10",
            "198.51.100.10",
        )
        _insert_event(
            connection,
            "current-2",
            (now - timedelta(seconds=1)).isoformat(),
            "192.0.2.10",
            "198.51.100.10",
        )
        _insert_event(
            connection,
            "prior-1",
            (now - timedelta(minutes=5)).isoformat(),
            "192.0.2.10",
            "198.51.100.10",
        )
        _insert_event(
            connection,
            "prior-2",
            (now - timedelta(minutes=6)).isoformat(),
            "192.0.2.10",
            "198.51.100.20",
        )

    alerts = database.get_previous_alerts(
        "192.0.2.10", exclude_event_ids=["current-1", "current-2"]
    )

    assert [event["event_id"] for event in alerts] == ["prior-1", "prior-2"]
    assert len(database.get_ip_history("192.0.2.10")) == 4
    assert [
        event["event_id"]
        for event in database.get_related_connections(
            "192.0.2.10", "198.51.100.10"
        )
    ] == ["current-1", "current-2", "prior-1"]


def test_investigation_summary_reports_each_retrieval_category_count(monkeypatch):
    incident = {
        "incident_id": "incident-counts",
        "source_ip": "192.0.2.10",
        "dest_ip": "198.51.100.10",
        "events": [{"event_id": "current-alert", "rule_hits": []}],
    }
    monkeypatch.setattr(
        workflow,
        "tool_get_ip_history",
        lambda _: [{"event_id": f"history-{index}"} for index in range(3)],
    )

    def previous_alerts(_ip, excluded):
        assert excluded == ["current-alert"]
        return [{"event_id": "prior-alert"}]

    monkeypatch.setattr(workflow, "tool_get_previous_alerts", previous_alerts)
    monkeypatch.setattr(workflow, "tool_get_login_attempts", lambda _: [])
    monkeypatch.setattr(
        workflow,
        "tool_get_related_connections",
        lambda *_: [{"event_id": "matching-connection"}],
    )
    monkeypatch.setattr(workflow, "tool_get_asset_context", lambda *_: {"name": "unknown"})

    result = workflow.investigation_agent(incident)

    assert len(result["ip_history"]) == 3
    assert len(result["related_connections"]) == 1
    assert len(result["previous_alerts"]) == 1
    assert "3 IP-history event(s)" in result["summary"]
    assert "1 matching connection(s)" in result["summary"]
    assert "1 prior alert(s)" in result["summary"]
    assert "3 related flow(s)" not in result["summary"]


def test_threat_evidence_ids_reach_report_without_inventing_confidence(monkeypatch):
    monkeypatch.setattr(workflow, "complete", lambda *_: None)
    monkeypatch.setattr(workflow, "llm_enabled", lambda: False)
    monkeypatch.setattr(
        workflow,
        "tool_get_attack_mapping",
        lambda _: {"technique_id": None, "technique": None, "tactic": None},
    )
    incident = {
        "incident_id": "incident-evidence",
        "attack_type": "PortScan",
        "events": [{"event_id": "alert-1"}],
    }
    investigation = {
        "incident_id": "incident-evidence",
        "alert_ids": ["alert-1"],
        "evidence": [
            {"evidence_id": "evidence-1"},
            {"evidence_id": "evidence-1"},
        ],
        "source_ip": "192.0.2.10",
        "dest_ip": "198.51.100.10",
        "previous_alerts": [],
        "failed_login_count": 0,
        "rule_evidence": [],
        "asset": {},
        "summary": "Collected one prior event and one matching connection.",
    }

    threat_analysis = workflow.threat_analysis_agent(incident, investigation)
    report = reporting_agent(
        incident,
        investigation,
        threat_analysis,
        None,
        None,
        None,
    )

    assert threat_analysis["evidence_ids"] == ["alert-1", "evidence-1"]
    assert report.attack_details.evidence_ids == ["alert-1", "evidence-1"]
    assert report.attack_details.confidence is None
    assert (
        report.investigation_findings["summary"]
        == "Collected one prior event and one matching connection."
    )


def test_api_and_report_label_hybrid_and_ml_decisions_separately(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(database, "DATABASE_DIR", tmp_path)
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "labels.db")
    database.initialize_database()
    now = datetime.now(timezone.utc).isoformat()
    with database.get_connection() as connection:
        _insert_event(
            connection,
            "hybrid-event",
            now,
            "192.0.2.10",
            "198.51.100.10",
            evidence={"ml": {"binary_label": 0}},
        )

    with TestClient(app) as client:
        api_events = client.get("/events").json()["events"]
    event = next(item for item in api_events if item["event_id"] == "hybrid-event")
    report = reporting_agent(
        {"incident_id": "hybrid-incident", "events": [event]},
        {},
        {},
        None,
        None,
        None,
    )

    assert event["binary_label"] == event["final_detection_binary_label"] == 1
    assert event["prediction"] == event["final_detection_label"] == "ATTACK"
    assert event["ml_model_label"] == 0
    assert report.detection_details["events"][0]["final_detection_label"] == "ATTACK"
    assert report.detection_details["events"][0]["final_detection_binary_label"] == 1
    assert report.detection_details["events"][0]["ml_model_label"] == 0


def test_timeline_deduplicates_event_ids_and_keeps_specific_categories():
    report = reporting_agent(
        {
            "incident_id": "timeline-dedup",
            "events": [{"event_id": "current", "timestamp": "2026-12-10T09:00:00Z"}],
        },
        {
            "previous_alerts": [
                {"event_id": "prior-alert", "timestamp": "2026-12-10T08:00:00Z"}
            ],
            "related_connections": [
                {"event_id": "prior-alert", "timestamp": "2026-12-10T08:00:00Z"},
                {"event_id": "related", "timestamp": "2026-12-10T07:00:00Z"},
            ],
            "ip_history": [
                {"event_id": "prior-alert", "timestamp": "2026-12-10T08:00:00Z"},
                {"event_id": "history", "timestamp": "2026-12-10T06:00:00Z"},
                {"event_id": "current", "timestamp": "2026-12-10T09:00:00Z"},
            ],
        },
        {},
        None,
        None,
        None,
    )

    by_id = {}
    for entry in report.incident_timeline:
        event_id = entry.get("details", {}).get("event_id")
        if event_id:
            by_id.setdefault(event_id, []).append(entry["event"])

    assert by_id["current"] == ["Detection event"]
    assert by_id["prior-alert"] == ["Prior detection alert"]
    assert by_id["related"] == ["Related network connection"]
    assert by_id["history"] == ["Related historical event"]
