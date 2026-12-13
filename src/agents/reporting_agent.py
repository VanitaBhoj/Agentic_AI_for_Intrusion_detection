"""Evidence-grounded incident report generation and Markdown rendering."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import fields
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from src.agents.contracts import (
    IncidentReport,
    MitreMappingResult,
    ResponseRecommendation,
    RiskAssessmentResult,
    ThreatAnalysisResult,
)


def _payload(value: object) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    serializer = getattr(value, "to_dict", None)
    if callable(serializer):
        result = serializer()
        if isinstance(result, Mapping):
            return dict(result)
    return {}


def _detection_labels(event: Mapping[str, Any]) -> dict[str, Any]:
    evidence = event.get("evidence")
    ml_evidence = evidence.get("ml") if isinstance(evidence, Mapping) else None
    return {
        "final_detection_label": _available(event.get("prediction")),
        "final_detection_binary_label": _available(event.get("binary_label")),
        "ml_model_label": _available(
            ml_evidence.get("binary_label")
            if isinstance(ml_evidence, Mapping)
            else None
        ),
    }


def _available(value: Any) -> Any:
    if value is None or value == "":
        return "Unavailable"
    return value


def _prefer(value: Any, fallback: Any) -> Any:
    return fallback if value is None else value


def _timestamp(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = value.strip()
    try:
        datetime.fromisoformat(candidate.replace("Z", "+00:00"))
    except ValueError:
        return None
    return candidate


def _timeline_entry(timestamp: Any, event: str, details: Any = None) -> dict[str, Any] | None:
    valid_timestamp = _timestamp(timestamp)
    if valid_timestamp is None:
        return None
    entry: dict[str, Any] = {"timestamp": valid_timestamp, "event": event}
    if details:
        entry["details"] = details
    return entry


def _contract_payload(value: object, contract: type) -> dict[str, Any] | None:
    payload = _payload(value)
    if not payload:
        return None
    names = {item.name for item in fields(contract)}
    return {key: item for key, item in payload.items() if key in names}


def _evidence_references(
    investigation: Mapping[str, Any],
    threat_analysis: Mapping[str, Any],
    mitre_mapping: Mapping[str, Any],
) -> list[str]:
    references: list[str] = []

    def add(value: Any) -> None:
        if isinstance(value, str):
            if value and value not in references:
                references.append(value)
        elif isinstance(value, (list, tuple)):
            for item in value:
                add(item)

    add(investigation.get("related_alert_ids"))
    add(investigation.get("alert_ids"))
    add(threat_analysis.get("evidence_ids"))
    add(mitre_mapping.get("evidence_ids"))
    for evidence in investigation.get("evidence", []) or []:
        add(_payload(evidence).get("evidence_id"))
    return references


def _build_timeline(
    incident: Mapping[str, Any],
    investigation: Mapping[str, Any],
    response: Mapping[str, Any],
    generated_at: str,
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    represented_event_ids: set[str] = set()
    entry = _timeline_entry(incident.get("created_at"), "Incident opened")
    if entry:
        entries.append(entry)

    events = incident.get("events", [])
    for event in events if isinstance(events, (list, tuple)) else []:
        data = _payload(event)
        event_id = data.get("event_id")
        if isinstance(event_id, str) and event_id in represented_event_ids:
            continue
        entry = _timeline_entry(
            data.get("timestamp"),
            "Detection event",
            {
                key: data[key]
                for key in ("event_id", "prediction", "attack_type", "risk_score", "severity")
                if data.get(key) is not None
            }
            | _detection_labels(data),
        )
        if entry:
            entries.append(entry)
            if isinstance(event_id, str):
                represented_event_ids.add(event_id)

    evidence_items = investigation.get("evidence", [])
    for evidence in evidence_items if isinstance(evidence_items, (list, tuple)) else []:
        data = _payload(evidence)
        entry = _timeline_entry(
            data.get("timestamp"),
            "Investigation evidence",
            {
                key: data[key]
                for key in ("evidence_id", "evidence_type", "description")
                if data.get(key) is not None
            },
        )
        if entry:
            entries.append(entry)

    investigation_timeline_fields = (
        ("previous_alerts", "Prior detection alert"),
        ("related_connections", "Related network connection"),
        ("ip_history", "Related historical event"),
        ("login_attempts", "Authentication telemetry"),
        ("rule_evidence", "Detection rule evidence"),
    )
    for field_name, label in investigation_timeline_fields:
        records = investigation.get(field_name, [])
        for record in records if isinstance(records, (list, tuple)) else []:
            data = _payload(record)
            event_id = data.get("event_id")
            if isinstance(event_id, str) and event_id in represented_event_ids:
                continue
            entry = _timeline_entry(
                data.get("timestamp"),
                label,
                {
                    key: data[key]
                    for key in (
                        "event_id",
                        "source_ip",
                        "dest_ip",
                        "dest_port",
                        "service",
                        "success",
                        "name",
                        "attack_type",
                        "prediction",
                        "risk_score",
                        "severity",
                    )
                    if data.get(key) is not None
                },
            )
            if entry:
                entries.append(entry)
                if isinstance(event_id, str):
                    represented_event_ids.add(event_id)

    entry = _timeline_entry(
        response.get("created_at"),
        "Response recommendation generated",
        {
            **{
                key: response[key]
                for key in ("response_action_id", "playbook_id")
                if response.get(key) is not None
            },
            **(
                {"status_at_generation": response["status"]}
                if response.get("status") is not None
                else {}
            ),
        },
    )
    if entry:
        entries.append(entry)

    entry = _timeline_entry(generated_at, "Incident report generated")
    if entry:
        entries.append(entry)

    def sort_key(item: dict[str, Any]) -> datetime:
        return datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")).astimezone(
            timezone.utc
        )

    return sorted(entries, key=sort_key)


def _executive_summary(
    incident_id: str,
    attack_type: Any,
    risk_score: Any,
    severity: Any,
    response: Mapping[str, Any],
) -> str:
    classification = attack_type if isinstance(attack_type, str) and attack_type else "Unknown"
    score_text = f"{risk_score}/100" if risk_score is not None else "Unavailable"
    severity_text = severity if isinstance(severity, str) and severity else "Unavailable"
    response_status = response.get("status")
    response_text = (
        f"Response recommendation status is {response_status}."
        if isinstance(response_status, str) and response_status
        else "No response recommendation is available."
    )
    execution_status = response.get("execution_status")
    if execution_status == "NOT_EXECUTED":
        execution_text = "No response action was executed."
    elif execution_status == "SIMULATED":
        execution_text = (
            "The approved response was simulated in demo mode; no system changes were made."
        )
    elif execution_status:
        execution_text = f"Recorded response execution status: {execution_status}."
    else:
        execution_text = "Response execution status is unavailable."
    return (
        f"Incident {incident_id}: the recorded classification is {classification}; "
        f"risk is {score_text} with severity {severity_text}. "
        f"{response_text} {execution_text}"
    )


def reporting_agent(
    incident: Mapping[str, Any] | object,
    investigation: Mapping[str, Any] | object,
    threat_analysis: Mapping[str, Any] | object,
    mitre_mapping: Mapping[str, Any] | object | None,
    risk_assessment: Mapping[str, Any] | object | None,
    response: Mapping[str, Any] | object | None,
) -> IncidentReport:
    """Create a report using only incident, agent, and response records supplied."""

    incident_data = _payload(incident)
    investigation_data = _payload(investigation)
    threat_data = _payload(threat_analysis)
    mitre_data = _payload(mitre_mapping)
    risk_data = _payload(risk_assessment)
    response_data = _payload(response)

    incident_id_value = incident_data.get("incident_id")
    incident_id = (
        incident_id_value
        if isinstance(incident_id_value, str) and incident_id_value
        else "Unknown"
    )
    generated_at = datetime.now(timezone.utc).isoformat()
    events_value = incident_data.get("events", [])
    events = list(events_value) if isinstance(events_value, (list, tuple)) else []
    first_event = _payload(events[0]) if events else {}
    attack_type = (
        threat_data.get("attack_type")
        or incident_data.get("attack_type")
        or first_event.get("attack_type")
    )
    reported_events = []
    for event in events:
        event_data = _payload(event)
        reported_events.append(
            {
                key: event_data[key]
                for key in (
                    "event_id",
                    "timestamp",
                    "prediction",
                    "attack_type",
                    "binary_label",
                    "risk_score",
                    "severity",
                    "dest_port",
                )
                if event_data.get(key) is not None
            }
            | _detection_labels(event_data)
        )

    detection_details = {
        "prediction": _available(first_event.get("prediction")),
        **_detection_labels(first_event),
        "attack_type": _available(attack_type),
        "risk_score": _available(
            _prefer(risk_data.get("risk_score"), incident_data.get("risk_score"))
        ),
        "severity": _available(
            _prefer(risk_data.get("severity"), incident_data.get("severity"))
        ),
        "event_count": _available(incident_data.get("event_count")),
        "events": reported_events,
    }

    incident_information = {
        "incident_id": incident_id,
        "status": _available(incident_data.get("status")),
        "created_at": _available(incident_data.get("created_at")),
        "updated_at": _available(incident_data.get("updated_at")),
        "source_ip": _available(
            incident_data.get("source_ip") or investigation_data.get("source_ip")
        ),
        "destination_ip": _available(
            incident_data.get("dest_ip")
            or incident_data.get("destination_ip")
            or investigation_data.get("dest_ip")
            or investigation_data.get("destination_ip")
        ),
    }

    investigation_findings = {
        key: investigation_data[key]
        for key in (
            "summary",
            "investigation_summary",
            "asset",
            "asset_context",
            "rule_evidence",
            "previous_alerts",
            "ip_history",
            "login_attempts",
            "failed_login_count",
            "related_connections",
        )
        if investigation_data.get(key) is not None
    }
    if not investigation_findings:
        investigation_findings["summary"] = "Investigation findings unavailable."

    evidence_references = _evidence_references(
        investigation_data, threat_data, mitre_data
    )

    response_contract = _contract_payload(response, ResponseRecommendation)
    if response_contract is not None:
        response_contract.setdefault("incident_id", incident_id)
    response_details = (
        ResponseRecommendation.from_dict(response_contract)
        if response_contract is not None
        else None
    )
    approval_status = response_data.get("status")
    approval_history: list[dict[str, Any]] = []
    if response_data:
        approval_history.append(
            {
                "response_action_id": response_data.get("response_action_id"),
                "status": _available(approval_status),
                "decision": response_data.get("workflow_metadata", {}).get("decision")
                if isinstance(response_data.get("workflow_metadata"), Mapping)
                else None,
                "decided_by": response_data.get("workflow_metadata", {}).get("decided_by")
                if isinstance(response_data.get("workflow_metadata"), Mapping)
                else None,
                "decided_at": response_data.get("workflow_metadata", {}).get("decided_at")
                if isinstance(response_data.get("workflow_metadata"), Mapping)
                else None,
                "execution_status": response_data.get("execution_status", "NOT_EXECUTED"),
                "simulation_result": response_data.get("simulation_result"),
            }
        )

    recommendations: list[str] = []
    actions = response_data.get("recommended_actions", [])
    if isinstance(actions, (list, tuple)):
        recommendations.extend(item for item in actions if isinstance(item, str) and item)
    if response_data.get("status") == "APPROVED" and actions:
        if response_data.get("execution_status") == "SIMULATED":
            recommendations.append(
                "Approved response actions were simulated; no system changes were made."
            )
        else:
            recommendations.append(
                "The recommendation is approved but remains unexecuted; no containment is claimed."
            )
    elif response_data.get("status") == "PENDING_APPROVAL":
        recommendations.append("The recommendation is awaiting an analyst decision.")
    elif response_data.get("status") == "REJECTED":
        recommendations = [
            item for item in recommendations
            if item not in response_data.get("recommended_actions", [])
        ]
        recommendations.append(
            "The response recommendation was rejected and was not executed."
        )

    mitre_contract = _contract_payload(mitre_mapping, MitreMappingResult)
    risk_contract = _contract_payload(risk_assessment, RiskAssessmentResult)
    threat_contract = _contract_payload(threat_analysis, ThreatAnalysisResult)
    if threat_contract is not None:
        threat_contract.setdefault("attack_type", attack_type)
        if threat_contract.get("analysis_summary") is None:
            threat_contract["analysis_summary"] = threat_data.get("narrative")

    timeline = _build_timeline(
        incident_data, investigation_data, response_data, generated_at
    )
    return IncidentReport(
        report_id=str(uuid4()),
        incident_id=incident_id,
        generated_at=generated_at,
        executive_summary=_executive_summary(
            incident_id,
            attack_type,
            _prefer(risk_data.get("risk_score"), incident_data.get("risk_score")),
            _prefer(risk_data.get("severity"), incident_data.get("severity")),
            response_data,
        ),
        incident_information=incident_information,
        detection_details=detection_details,
        investigation_findings=investigation_findings,
        incident_timeline=timeline,
        attack_details=(
            ThreatAnalysisResult.from_dict(threat_contract)
            if threat_contract is not None
            else None
        ),
        mitre_mapping=(
            MitreMappingResult.from_dict(mitre_contract)
            if mitre_contract is not None
            else None
        ),
        risk_assessment=(
            RiskAssessmentResult.from_dict(risk_contract)
            if risk_contract is not None
            else None
        ),
        response_details=response_details,
        human_approval_history=approval_history,
        evidence_references=evidence_references,
        recommendations=recommendations,
    )


def refresh_report_approval_history(
    report: IncidentReport,
    response_actions: list[dict[str, Any]],
    audit_entries: list[dict[str, Any]],
    current_incident_status: str | None = None,
) -> IncidentReport:
    """Refresh persisted approval and lifecycle facts without changing report identity."""

    audit_by_action: dict[str, list[dict[str, Any]]] = {}
    for entry in audit_entries:
        action_id = entry.get("entity_id")
        if (
            isinstance(action_id, str)
            and entry.get("entity_type") == "response_action"
            and entry.get("action") in {"response.approved", "response.rejected"}
        ):
            audit_by_action.setdefault(action_id, []).append(entry)

    history_by_id = {
        item.get("response_action_id"): item
        for item in report.human_approval_history
        if item.get("response_action_id")
    }
    timeline = []
    for original_entry in report.incident_timeline:
        entry = dict(original_entry)
        details = entry.get("details")
        if (
            entry.get("event") == "Response recommendation generated"
            and isinstance(details, Mapping)
            and "status" in details
            and "status_at_generation" not in details
        ):
            details = dict(details)
            details["status_at_generation"] = details.pop("status")
            entry["details"] = details
        timeline.append(entry)
    current_action_ids = set(history_by_id)
    matching_current_action = None
    for action in response_actions:
        action_id = action.get("action_id")
        entry = history_by_id.get(action_id, {})
        status = action.get("status", entry.get("status", "Unavailable"))
        decisions = audit_by_action.get(action_id, [])
        latest_audit = decisions[-1] if decisions else {}
        audit_details = latest_audit.get("details")
        if not isinstance(audit_details, Mapping):
            audit_details = {}
        simulation_result = audit_details.get("simulation_result")
        execution_status = audit_details.get("execution_status", "NOT_EXECUTED")
        entry.update(
            {
                "response_action_id": action_id,
                "playbook_id": action.get("playbook_id"),
                "status": status,
                "decision": status if status in {"APPROVED", "REJECTED"} else None,
                "decided_by": action.get("decided_by"),
                "decided_at": action.get("decided_at"),
                "audit_recorded": bool(latest_audit),
                "execution_status": execution_status,
                "simulation_result": simulation_result,
            }
        )
        if action_id:
            history_by_id[action_id] = entry
        already_timed = any(
            isinstance(item.get("details"), Mapping)
            and item["details"].get("response_action_id") == action_id
            for item in timeline
        )
        if not already_timed:
            created = _timeline_entry(
                action.get("created_at"),
                "Response recommendation recorded",
                {"response_action_id": action_id, "status": status},
            )
            if created:
                timeline.append(created)
        decided = _timeline_entry(
            action.get("decided_at"),
            "Human approval decision recorded",
            {
                "response_action_id": action_id,
                "decision": status,
                "decided_by": action.get("decided_by"),
            },
        )
        if decided:
            timeline.append(decided)
        if isinstance(simulation_result, Mapping):
            simulation_time = simulation_result.get("simulated_at")
            already_simulated = any(
                item.get("event") == "Approved response simulated"
                and isinstance(item.get("details"), Mapping)
                and item["details"].get("response_action_id") == action_id
                for item in timeline
            )
            simulation_entry = None if already_simulated else _timeline_entry(
                simulation_time,
                "Approved response simulated",
                {
                    "response_action_id": action_id,
                    "execution_status": execution_status,
                    "simulation_result": simulation_result,
                },
            )
            if simulation_entry:
                timeline.append(simulation_entry)
        if action_id in current_action_ids:
            matching_current_action = action

    response_details = report.response_details
    if matching_current_action is not None and response_details is not None:
        response_payload = response_details.to_dict()
        response_payload["status"] = matching_current_action.get(
            "status", response_payload["status"]
        )
        matching_history = history_by_id.get(
            matching_current_action.get("action_id"), {}
        )
        response_payload["execution_status"] = matching_history.get(
            "execution_status", "NOT_EXECUTED"
        )
        response_payload["simulation_result"] = matching_history.get(
            "simulation_result"
        )
        response_details = ResponseRecommendation.from_dict(response_payload)

    category_priority = {
        "Detection event": 0,
        "Prior detection alert": 1,
        "Related network connection": 2,
        "Related historical event": 3,
    }
    unique_timeline: list[dict[str, Any]] = []
    event_entries: dict[str, dict[str, Any]] = {}
    for item in timeline:
        details = item.get("details")
        event_id = details.get("event_id") if isinstance(details, Mapping) else None
        if not isinstance(event_id, str):
            unique_timeline.append(item)
            continue
        current = event_entries.get(event_id)
        if current is None or category_priority.get(item.get("event"), 4) < category_priority.get(
            current.get("event"), 4
        ):
            event_entries[event_id] = item
    unique_timeline.extend(event_entries.values())
    timeline_map = {
        (item.get("timestamp"), item.get("event"), json.dumps(item.get("details", {}), sort_keys=True)): item
        for item in unique_timeline
    }
    sorted_timeline = sorted(
        timeline_map.values(),
        key=lambda item: datetime.fromisoformat(
            item["timestamp"].replace("Z", "+00:00")
        ).astimezone(timezone.utc),
    )
    recommendations = [
        item
        for item in report.recommendations
        if item
        not in {
            "The recommendation is awaiting an analyst decision.",
            "The recommendation was rejected and was not executed.",
            "The recommendation is approved but remains unexecuted; no containment is claimed.",
            "Approved response actions were simulated; no system changes were made.",
        }
    ]
    current_status = (
        matching_current_action.get("status")
        if matching_current_action is not None
        else None
    )
    if current_status == "REJECTED" and response_details is not None:
        rejected_actions = set(response_details.recommended_actions)
        recommendations = [
            item for item in recommendations if item not in rejected_actions
        ]
    if current_status == "PENDING_APPROVAL":
        recommendations.append("The recommendation is awaiting an analyst decision.")
    elif current_status == "APPROVED":
        matching_history = (
            history_by_id.get(matching_current_action.get("action_id"), {})
            if matching_current_action is not None
            else {}
        )
        if matching_history.get("execution_status") == "SIMULATED":
            recommendations.append(
                "Approved response actions were simulated; no system changes were made."
            )
        else:
            recommendations.append(
                "The recommendation is approved but remains unexecuted; no containment is claimed."
            )
    elif current_status == "REJECTED":
        recommendations.append(
            "The recommendation was rejected and was not executed."
        )

    original_history_without_ids = [
        item
        for item in report.human_approval_history
        if not item.get("response_action_id")
    ]
    incident_information = dict(report.incident_information)
    if current_incident_status:
        incident_information["status"] = current_incident_status

    executive_summary = report.executive_summary
    if response_details is not None:
        detection = report.detection_details

        def known_value(value: Any) -> Any:
            return None if value in (None, "Unavailable") else value

        attack_type = (
            report.attack_details.attack_type
            if report.attack_details is not None
            else known_value(detection.get("attack_type"))
        )
        executive_summary = _executive_summary(
            report.incident_id,
            attack_type,
            known_value(detection.get("risk_score")),
            known_value(detection.get("severity")),
            response_details.to_dict(),
        )

    return IncidentReport.from_dict(
        {
            **report.to_dict(),
            "incident_information": incident_information,
            "executive_summary": executive_summary,
            "response_details": response_details,
            "human_approval_history": [
                *original_history_without_ids,
                *history_by_id.values(),
            ],
            "incident_timeline": sorted_timeline,
            "recommendations": recommendations,
        }
    )


def render_report_markdown(report: IncidentReport) -> str:
    """Render a readable analyst report without adding facts."""

    def field_label(value: str) -> str:
        return " ".join(
            word.capitalize()
            for word in value.replace("_", " ").replace("-", " ").split()
        )

    def display_value(value: Any) -> str:
        if value is None or value == "":
            return "Unavailable"
        if isinstance(value, bool):
            return "Yes" if value else "No"
        if isinstance(value, (dict, list, tuple)):
            return "See details below"
        return str(value)

    def markdown_details(value: Any, depth: int = 0) -> str:
        indent = "  " * depth
        if isinstance(value, Mapping):
            if not value:
                return f"{indent}- No details recorded."
            lines: list[str] = []
            for key, item in value.items():
                label = field_label(str(key))
                if isinstance(item, (Mapping, list, tuple)):
                    lines.append(f"{indent}- **{label}**")
                    lines.append(markdown_details(item, depth + 1))
                else:
                    lines.append(f"{indent}- **{label}:** {display_value(item)}")
            return "\n".join(lines)
        if isinstance(value, (list, tuple)):
            if not value:
                return f"{indent}- No items recorded."
            lines = []
            for index, item in enumerate(value, start=1):
                if isinstance(item, (Mapping, list, tuple)):
                    lines.append(f"{indent}- **Item {index}**")
                    lines.append(markdown_details(item, depth + 1))
                else:
                    lines.append(f"{indent}- {display_value(item)}")
            return "\n".join(lines)
        if isinstance(value, str):
            return f"{indent}{value}"
        return f"{indent}{display_value(value)}"

    def contract_dict(value: Any) -> Any:
        payload = _payload(value)
        return payload if payload else "Unavailable"

    def section(title: str, value: Any) -> str:
        return f"\n## {title}\n{markdown_details(value)}"

    sections = [
        f"# Incident Report: {report.incident_id}",
        f"\n**Report ID:** {report.report_id}  \n**Generated at:** {report.generated_at}",
        "\n## A. Executive Summary",
        report.executive_summary or "Unavailable.",
        section("B. Incident Information", report.incident_information),
        section("C. Detection Details", report.detection_details),
        section("D. Investigation Findings", report.investigation_findings),
        section("E. Threat Analysis", contract_dict(report.attack_details)),
        section("F. MITRE ATT&CK Mapping", contract_dict(report.mitre_mapping)),
        section("G. Risk Assessment", contract_dict(report.risk_assessment)),
        section("H. Response Recommendations", contract_dict(report.response_details)),
        section("I. Human Approval History", report.human_approval_history),
        section(
            "J. Evidence and Timeline",
            {
                "evidence_references": report.evidence_references,
                "incident_timeline": report.incident_timeline,
            },
        ),
        section("K. Analyst Recommendations", report.recommendations),
    ]
    return "\n".join(sections).rstrip() + "\n"
