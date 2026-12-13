"""Ordered investigation, threat analysis, mapping, risk, and response workflow."""

from __future__ import annotations

import math
from datetime import datetime, timezone
from uuid import uuid4

from src.agents.contracts import (
    AgentWorkflowContext,
    IncidentReport,
    MitreMappingResult,
    ResponseRecommendation,
    RiskAssessmentResult,
)
from src.agents.mitre import mitre_attack_agent
from src.agents.reporting_agent import reporting_agent
from src.agents.risk_agent import risk_assessment_agent
from src.agents.tools import (
    AVAILABLE_TOOLS,
    tool_get_asset_context,
    tool_get_attack_mapping,
    tool_get_ip_history,
    tool_get_login_attempts,
    tool_get_playbook,
    tool_get_previous_alerts,
    tool_get_related_connections,
)
from src.database import get_incident, log_audit, save_agent_run, save_response_action
from src.event_confidence import latest_classifier_confidence
from src.llm import complete, llm_enabled


def _summarize_events(events: list[dict]) -> list[dict]:
    return [
        {
            "event_id": item.get("event_id"),
            "timestamp": item.get("timestamp"),
            "prediction": item.get("prediction"),
            "attack_type": item.get("attack_type"),
            "risk_score": item.get("risk_score"),
            "severity": item.get("severity"),
            "dest_port": item.get("dest_port"),
        }
        for item in events[:20]
    ]


def investigation_agent(incident: dict) -> dict:
    source_ip = incident.get("source_ip")
    dest_ip = incident.get("dest_ip")
    latest = incident["events"][0] if incident.get("events") else {}
    history = tool_get_ip_history(source_ip)
    incident_event_ids = [
        event["event_id"]
        for event in incident.get("events", [])
        if isinstance(event.get("event_id"), str)
    ]
    previous = tool_get_previous_alerts(source_ip, incident_event_ids)
    logins = tool_get_login_attempts(source_ip)
    related = tool_get_related_connections(source_ip, dest_ip)
    asset = tool_get_asset_context(latest.get("asset_id"), latest.get("dest_port"))
    failed_logins = sum(1 for item in logins if not item.get("success"))
    return {
        "step": 1,
        "agent": "investigation",
        "title": "Investigation Agent",
        "tools_used": AVAILABLE_TOOLS[:5],
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "asset": asset,
        "ip_history": _summarize_events(history),
        "previous_alerts": _summarize_events(previous),
        "login_attempts": logins[:30],
        "failed_login_count": failed_logins,
        "related_connections": _summarize_events(related),
        "alert_ids": [item.get("event_id") for item in incident.get("events", [])],
        "related_alert_ids": [
            item["event_id"]
            for item in incident.get("events", [])
            if isinstance(item.get("event_id"), str)
        ],
        "rule_evidence": [
            hit
            for event in incident.get("events", [])
            for hit in (event.get("rule_hits") or [])
        ],
        "summary": (
            f"Collected history for {source_ip or 'unknown IP'}: "
            f"{len(history)} IP-history event(s), {len(related)} matching "
            f"connection(s), {len(previous)} prior alert(s), "
            f"{failed_logins} failed login attempt(s), asset {asset.get('name')}."
        ),
    }


def threat_analysis_agent(incident: dict, investigation: dict) -> dict:
    attack_type = incident.get("attack_type")
    mapping = tool_get_attack_mapping(attack_type)
    confidence = latest_classifier_confidence(incident.get("events"))
    recurrence = len(investigation["previous_alerts"])
    event_count = incident.get("event_count", len(incident.get("events", [])))
    failed_logins = investigation.get("failed_login_count", 0)
    evidence = (
        f"Incident ID: {incident['incident_id']}\n"
        f"Alert IDs: {investigation['alert_ids']}\n"
        f"Source IP: {investigation.get('source_ip')}\n"
        f"Destination IP: {investigation.get('dest_ip')}\n"
        f"Event count: {event_count}\n"
        f"Risk: {incident.get('risk_score')} ({incident.get('severity')})\n"
        f"Detector label: {attack_type or 'none'}\n"
        f"MITRE: {mapping.get('technique_id')} {mapping.get('technique')} / {mapping.get('tactic')}\n"
        f"Prior alerts: {recurrence}\n"
        f"Failed logins: {failed_logins}\n"
        f"Rules: {[item.get('name') for item in investigation.get('rule_evidence') or []]}\n"
        f"Asset: {investigation.get('asset')}\n"
    )
    fallback = (
        f"Incident {incident['incident_id']} groups {event_count} correlated event(s) "
        f"from {investigation.get('source_ip') or 'unknown source'} "
        f"toward {investigation.get('dest_ip') or 'unknown destination'}. "
        f"Highest observed risk is {incident.get('risk_score')} ({incident.get('severity')}). "
    )
    if attack_type:
        fallback += (
            f"The hybrid detector labeled the behavior as {attack_type}. "
            f"This is consistent with MITRE ATT&CK {mapping.get('technique_id')} "
            f"({mapping.get('technique')}) under tactic {mapping.get('tactic')}. "
        )
    if failed_logins:
        fallback += f"Auth telemetry shows {failed_logins} failed login attempt(s) for this IP. "
    if investigation["rule_evidence"]:
        rule_names = ", ".join(sorted({item["name"] for item in investigation["rule_evidence"]}))
        fallback += f"Deterministic rules that fired: {rule_names}. "
    fallback += "Explanation is limited to stored alert IDs, rules, models, and retrieved telemetry."

    narrative = complete(
        "You are the Threat Analysis Agent in a SOC IDS. "
        "Rewrite the evidence into a short analyst narrative. "
        "Do not add facts that are not in the evidence. Keep every alert identifier.",
        evidence + "\nFallback narrative:\n" + fallback,
    ) or fallback
    evidence_ids = list(
        dict.fromkeys(
            [
                *(
                    item
                    for item in investigation.get("alert_ids", [])
                    if isinstance(item, str) and item
                ),
                *(
                    item.get("evidence_id")
                    for item in investigation.get("evidence", [])
                    if isinstance(item, dict)
                    and isinstance(item.get("evidence_id"), str)
                    and item.get("evidence_id")
                ),
            ]
        )
    )

    return {
        "step": 2,
        "agent": "threat-analysis",
        "title": "Threat Analysis Agent",
        "attack_type": attack_type,
        "confidence": confidence,
        "mitre": mapping,
        "event_count": event_count,
        "recurrence": recurrence,
        "failed_login_count": failed_logins,
        "narrative": narrative,
        "llm_used": llm_enabled() and narrative != fallback,
        "alert_ids": investigation["alert_ids"],
        "evidence_ids": evidence_ids,
        "grounded": True,
    }


_DISRUPTIVE_MARKERS = (
    "block",
    "rate-limit",
    "rate limit",
    "throttle",
    "lock",
    "isolate",
    "contain",
    "disable",
    "quarantine",
    "restart",
    "terminate",
    "kill",
    "firewall",
    "restrict access",
    "deny access",
)

_NON_DISRUPTIVE_MARKERS = (
    "preserve",
    "retain",
    "notify",
    "notification",
    "alert",
    "audit",
    "review",
    "monitor",
    "confirm",
    "collect",
    "investigate",
    "document",
    "escalate",
    "inspect",
    "record",
)

_RISK_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def _response_value(value: object, key: str, default=None):
    if isinstance(value, dict):
        return value.get(key, default)
    return getattr(value, key, default)


def _score_value(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or not 0 <= value <= 100:
        return None
    return float(value)


def _risk_level(risk_score: float | None, severity: object) -> str | None:
    named_level = severity.upper() if isinstance(severity, str) else None
    if named_level not in _RISK_LEVELS:
        named_level = None
    score_level = None
    if risk_score is not None:
        if risk_score >= 85:
            score_level = "CRITICAL"
        elif risk_score >= 60:
            score_level = "HIGH"
        elif risk_score >= 30:
            score_level = "MEDIUM"
        else:
            score_level = "LOW"
    if named_level is None:
        return score_level
    if score_level is None:
        return named_level
    return max((named_level, score_level), key=_RISK_LEVELS.index)


def _is_disruptive_action(action: str, playbook_disruptive: bool) -> bool:
    normalized = action.casefold()
    if any(marker in normalized for marker in _DISRUPTIVE_MARKERS):
        return True
    if any(marker in normalized for marker in _NON_DISRUPTIVE_MARKERS):
        return False
    return playbook_disruptive


def _investigation_references(investigation: object) -> list[str]:
    references: list[str] = []
    for field in ("alert_ids", "related_alert_ids"):
        values = _response_value(investigation, field, [])
        if isinstance(values, (list, tuple)):
            references.extend(
                item for item in values if isinstance(item, str) and item
            )
    evidence = _response_value(investigation, "evidence", [])
    for item in evidence if isinstance(evidence, (list, tuple)) else []:
        evidence_id = _response_value(item, "evidence_id")
        if isinstance(evidence_id, str) and evidence_id:
            references.append(evidence_id)
    return list(dict.fromkeys(references))


def _add_action(actions: list[str], action: str) -> None:
    if action.casefold() not in {existing.casefold() for existing in actions}:
        actions.append(action)


def response_agent(
    incident: dict,
    analysis: dict,
    mitre_mapping=None,
    risk_assessment: RiskAssessmentResult | dict | None = None,
    investigation: dict | None = None,
) -> ResponseRecommendation:
    """Create risk-aware recommendations; never execute response actions."""

    attack_type = _response_value(analysis, "attack_type") or incident.get("attack_type")
    if mitre_mapping is None:
        mitre_mapping = analysis.get("mitre_agent") or analysis.get("mitre")
    playbook = tool_get_playbook(attack_type)
    risk_score = _score_value(_response_value(risk_assessment, "risk_score"))
    if risk_score is None:
        risk_score = _score_value(incident.get("risk_score"))
    severity = _response_value(risk_assessment, "severity") or incident.get("severity")
    level = _risk_level(risk_score, severity)

    playbook_actions = playbook.get("recommended_actions", [])
    if not isinstance(playbook_actions, list):
        playbook_actions = []
    playbook_actions = [item for item in playbook_actions if isinstance(item, str) and item]
    playbook_is_disruptive = bool(playbook.get("disruptive", False))
    classified = [
        (action, _is_disruptive_action(action, playbook_is_disruptive))
        for action in playbook_actions
    ]

    if level in {"LOW", "MEDIUM"} or level is None:
        actions = [action for action, disruptive in classified if not disruptive]
    else:
        actions = [action for action, _ in classified]

    if level == "LOW":
        _add_action(actions, "Continue monitoring the source and affected asset.")
        _add_action(actions, "Retain the incident and supporting evidence in the audit trail.")
        if not _investigation_references(investigation or {}):
            _add_action(actions, "Continue investigation to validate the available alert.")
    elif level == "MEDIUM":
        _add_action(actions, "Increase monitoring of the source and affected asset.")
        _add_action(actions, "Investigate related alerts and available telemetry.")
        _add_action(actions, "Notify the security analyst for review.")
    elif level == "HIGH":
        if not any(
            _is_disruptive_action(action, playbook_is_disruptive)
            for action in actions
        ):
            _add_action(
                actions,
                "Prepare containment options for analyst approval; no containment action is executed.",
            )
    elif level == "CRITICAL":
        if not any(
            _is_disruptive_action(action, playbook_is_disruptive)
            for action in actions
        ):
            _add_action(
                actions,
                "Prepare urgent containment options for analyst approval; no containment action is executed.",
            )
        _add_action(
            actions,
            "Prepare a high-priority incident notification for the analyst/on-call team.",
        )

    action_disruptive = [
        _is_disruptive_action(action, playbook_is_disruptive) for action in actions
    ]
    disruptive_actions = [
        action for action, disruptive in zip(actions, action_disruptive) if disruptive
    ]
    non_disruptive_actions = [
        action for action, disruptive in zip(actions, action_disruptive) if not disruptive
    ]
    requires_approval = bool(
        disruptive_actions or (playbook.get("requires_approval") and actions)
    )
    status = "PENDING_APPROVAL" if requires_approval else "RECOMMENDED"

    references = _investigation_references(investigation or {})
    rule_evidence = _response_value(investigation or {}, "rule_evidence", [])
    rule_names = [
        item.get("name")
        for item in rule_evidence
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    ] if isinstance(rule_evidence, (list, tuple)) else []
    evidence_context = []
    if references:
        evidence_context.append(f"alert/evidence IDs {', '.join(references)}")
    if rule_names:
        evidence_context.append(f"observed rules {', '.join(sorted(set(rule_names)))}")
    investigation_summary = _response_value(
        investigation or {}, "summary"
    ) or _response_value(investigation or {}, "investigation_summary")
    if isinstance(investigation_summary, str) and investigation_summary:
        evidence_context.append(investigation_summary)
    failed_logins = _response_value(investigation or {}, "failed_login_count")
    if isinstance(failed_logins, int) and not isinstance(failed_logins, bool):
        evidence_context.append(f"{failed_logins} recorded failed login attempt(s)")
    evidence_text = "; ".join(evidence_context) or "no investigation evidence references were supplied"

    technique_id = _response_value(mitre_mapping, "technique_id")
    technique_context = (
        f"MITRE ATT&CK {technique_id} is available as context"
        if isinstance(technique_id, str) and technique_id
        else "no MITRE technique mapping is available"
    )
    risk_context = (
        f"risk {risk_score:g}/100 ({level})"
        if risk_score is not None and level
        else f"risk score unavailable ({level or 'unclassified'} severity)"
    )

    action_rationales = []
    for action, disruptive in zip(actions, action_disruptive):
        action_purpose = (
            "supports containment consideration"
            if disruptive
            else "supports monitoring, evidence preservation, investigation, or notification"
        )
        approval_note = (
            "It requires explicit human approval and is not executed."
            if disruptive
            else "It is a recommendation only and is not executed."
        )
        action_rationales.append(
            {
                "action": action,
                "rationale": (
                    f"Recommended for {risk_context}; {action_purpose} based on "
                    f"{evidence_text}. {technique_context}. {approval_note}"
                ),
            }
        )

    rationale = (
        f"Selected playbook {playbook.get('playbook_id', 'unknown')} for "
        f"{attack_type or 'unclassified activity'}. Recommendations reflect "
        f"{risk_context} and {evidence_text}. {technique_context}. "
        "No network, host, or account action was executed."
    )

    return ResponseRecommendation(
        incident_id=str(incident.get("incident_id", "")),
        playbook_id=playbook.get("playbook_id"),
        recommended_actions=actions,
        action_rationales=action_rationales,
        disruptive_actions=disruptive_actions,
        non_disruptive_actions=non_disruptive_actions,
        disruptive=bool(disruptive_actions),
        requires_approval=requires_approval,
        status=status,
        risk_level=level,
        execution_status="NOT_EXECUTED",
        rationale=rationale,
    )


def run_investigation_workflow(incident_id: str) -> dict:
    incident = get_incident(incident_id)
    if not incident:
        raise ValueError(f"Incident not found: {incident_id}")
    if not incident.get("events"):
        raise ValueError("Incident has no detection events to investigate.")

    investigation = investigation_agent(incident)
    analysis = threat_analysis_agent(incident, investigation)
    errors: list[str] = []
    try:
        mitre_mapping = mitre_attack_agent(investigation, analysis)
    except Exception as exc:
        errors.append(f"mitre: {exc}")
        mitre_mapping = MitreMappingResult(
            justification="MITRE ATT&CK mapping failed; no mapping was assigned.",
            confidence=0.0,
            mapping_status="unknown",
        )
    analysis["mitre_agent"] = mitre_mapping.to_dict()
    try:
        risk_assessment = risk_assessment_agent(
            incident, investigation, analysis, mitre_mapping
        )
    except Exception as exc:
        errors.append(f"risk_assessment: {exc}")
        stored_score = incident.get("risk_score")
        if (
            isinstance(stored_score, bool)
            or not isinstance(stored_score, (int, float))
            or not math.isfinite(stored_score)
            or not 0 <= stored_score <= 100
        ):
            stored_score = None
        stored_severity = incident.get("severity")
        if not isinstance(stored_severity, str) or not stored_severity:
            stored_severity = None
        risk_assessment = RiskAssessmentResult(
            risk_score=stored_score,
            severity=stored_severity,
            risk_factors=[
                "Risk assessment agent execution failed."
                " The validated stored incident score, if present, was retained."
            ],
            assessment_summary=(
                "Risk assessment could not be completed; the stored incident score "
                "is shown only if it was valid."
            ),
        )
    analysis["risk_assessment"] = risk_assessment.to_dict()
    recommendation_result = response_agent(
        incident,
        analysis,
        mitre_mapping,
        risk_assessment,
        investigation,
    )
    recommendation = (
        recommendation_result.to_dict()
        if isinstance(recommendation_result, ResponseRecommendation)
        else dict(recommendation_result)
    )
    recommendation.update(
        {
            "step": 5,
            "agent": "response",
            "title": "Response Agent",
            "note": "Recommendations are not executed by this prototype.",
            "alert_ids": analysis.get("alert_ids", investigation.get("alert_ids", [])),
            "mitre": analysis.get("mitre"),
        }
    )
    recommendation.setdefault(
        "requires_approval",
        recommendation.get("status") == "PENDING_APPROVAL",
    )
    recommendation.setdefault("execution_status", "NOT_EXECUTED")
    response_action_id = str(uuid4())
    recommendation["response_action_id"] = response_action_id
    recommendation["workflow_metadata"] = {
        "approval_status": recommendation.get("status", "RECOMMENDED"),
        "decision": None,
        "decided_by": None,
        "decided_at": None,
        "execution_status": "NOT_EXECUTED",
    }

    now = datetime.now(timezone.utc).isoformat()
    report: IncidentReport | None = None
    try:
        report = reporting_agent(
            incident,
            investigation,
            analysis,
            mitre_mapping,
            risk_assessment,
            {**recommendation, "created_at": now},
        )
    except Exception as exc:
        errors.append(f"reporting: {exc}")

    steps = [
        {"step": 1, "name": "Investigation Agent", "status": "complete"},
        {"step": 2, "name": "Threat Analysis Agent", "status": "complete"},
        {
            "step": 3,
            "name": "MITRE ATT&CK Agent",
            "status": "error"
            if any(error.startswith("mitre:") for error in errors)
            else "complete",
        },
        {
            "step": 4,
            "name": "Risk Assessment Agent",
            "status": "error"
            if any(error.startswith("risk_assessment:") for error in errors)
            else "complete",
        },
        {
            "step": 5,
            "name": "Response Agent",
            "status": "complete",
            "approval_status": recommendation["status"],
            "requires_approval": recommendation["requires_approval"],
            "execution_status": "NOT_EXECUTED",
        },
        {
            "step": 6,
            "name": "Reporting Agent",
            "status": "complete" if report is not None else "error",
        },
    ]
    context = AgentWorkflowContext(
        incident_id=incident_id,
        report=report,
        completed_stages=[
            item["name"] for item in steps if item["status"] == "complete"
        ],
        errors=list(errors),
    )
    run = {
        "run_id": str(uuid4()),
        "incident_id": incident_id,
        "created_at": now,
        "investigation": investigation,
        "analysis": analysis,
        "mitre_mapping": mitre_mapping.to_dict(),
        "risk_assessment": risk_assessment.to_dict(),
        "recommendation": recommendation,
        "report": report.to_dict() if report is not None else None,
        "context": context.to_dict(),
        "steps": steps,
        "errors": errors,
        "llm_enabled": llm_enabled(),
    }
    save_agent_run(run)

    action = {
        "action_id": response_action_id,
        "incident_id": incident_id,
        "created_at": now,
        "playbook_id": recommendation["playbook_id"],
        "actions": recommendation["recommended_actions"],
        "status": recommendation["status"],
        "decided_by": None,
        "decided_at": None,
    }
    save_response_action(action)
    log_audit("agent-orchestrator", "investigation.completed", "incident", incident_id, {
        "run_id": run["run_id"],
        "action_id": action["action_id"],
        "playbook_id": recommendation["playbook_id"],
    })
    return {
        **run,
        "response_action_id": action["action_id"],
    }
