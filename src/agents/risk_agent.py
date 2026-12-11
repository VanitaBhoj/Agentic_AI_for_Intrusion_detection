"""Risk assessment grounded in the IDS detector's stored scores and evidence."""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any

from src.agents.contracts import RiskAssessmentResult
from src.risk import compute_risk_score


def _get(value: Mapping[str, Any] | object, key: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        return value.get(key, default)
    return getattr(value, key, default)


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    result = float(value)
    return result if math.isfinite(result) else None


def _valid_score(value: Any) -> float | None:
    number = _number(value)
    return number if number is not None and 0 <= number <= 100 else None


def _valid_probability(value: Any) -> float | None:
    number = _number(value)
    return number if number is not None and 0 <= number <= 1 else None


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _event_risk_inputs(event: Mapping[str, Any]) -> tuple[dict[str, Any] | None, list[str]]:
    evidence = _mapping(event.get("evidence"))
    rules = _mapping(evidence.get("rules"))
    ml = _mapping(evidence.get("ml"))
    asset = _mapping(evidence.get("asset"))

    raw_inputs = {
        "rule_severity": rules.get("severity"),
        "classifier_confidence": ml.get("confidence", event.get("confidence")),
        "anomaly_score": ml.get("anomaly_score", event.get("anomaly_score")),
        "historical_count": evidence.get("historical_count"),
        "asset_criticality": asset.get("criticality"),
    }
    missing: list[str] = []
    numeric_inputs: dict[str, float] = {}
    for name, value in raw_inputs.items():
        number = _number(value)
        if number is None:
            missing.append(name)
        else:
            numeric_inputs[name] = number

    if event.get("prediction") in {"ATTACK", "BENIGN"}:
        predicted_attack = event["prediction"] == "ATTACK"
    elif event.get("binary_label") in {0, 1}:
        predicted_attack = event["binary_label"] == 1
    else:
        predicted_attack = None
        missing.append("predicted_attack")

    confidence = _valid_probability(numeric_inputs.get("classifier_confidence"))
    anomaly = _valid_probability(numeric_inputs.get("anomaly_score"))
    severity = numeric_inputs.get("rule_severity")
    asset_criticality = numeric_inputs.get("asset_criticality")
    history = numeric_inputs.get("historical_count")
    if confidence is None and "classifier_confidence" not in missing:
        missing.append("classifier_confidence (must be between 0 and 1)")
    if anomaly is None and "anomaly_score" not in missing:
        missing.append("anomaly_score (must be between 0 and 1)")
    if severity is not None and not 0 <= severity <= 100:
        missing.append("rule_severity (must be between 0 and 100)")
    if asset_criticality is not None and not 0 <= asset_criticality <= 1:
        missing.append("asset_criticality (must be between 0 and 1)")
    if history is not None and (history < 0 or not history.is_integer()):
        missing.append("historical_count (must be a non-negative integer)")
    if missing:
        return None, missing

    history_count = int(history)
    return {
        "rule_severity": severity,
        "classifier_confidence": confidence,
        "anomaly_score": anomaly,
        "historical_count": history_count,
        # predict_traffic supplies the same recent source-event count for both.
        "correlated_events": history_count,
        "asset_criticality": asset_criticality,
        "predicted_attack": predicted_attack,
    }, []


def _event_candidates(events: list[Any]) -> tuple[list[dict[str, Any]], list[str]]:
    candidates: list[dict[str, Any]] = []
    limitations: list[str] = []
    seen_ids: set[str] = set()

    for event_value in events:
        event = _mapping(event_value)
        event_id = event.get("event_id")
        if isinstance(event_id, str) and event_id:
            if event_id in seen_ids:
                continue
            seen_ids.add(event_id)

        stored_score_value = event.get("risk_score")
        stored_score = _valid_score(stored_score_value)
        if stored_score_value is not None and stored_score is None:
            limitations.append(
                f"Event {event_id or 'without an ID'} has an invalid stored risk score."
            )

        inputs, missing_inputs = _event_risk_inputs(event)
        recomputed = compute_risk_score(**inputs) if inputs is not None else None
        if inputs is None and missing_inputs:
            limitations.append(
                f"Event {event_id or 'without an ID'} cannot be independently "
                f"recomputed; missing or invalid inputs: {', '.join(missing_inputs)}."
            )
        candidates.append(
            {
                "event": event,
                "stored_score": stored_score,
                "recomputed": recomputed,
                "score": stored_score
                if stored_score is not None
                else (recomputed["risk_score"] if recomputed else None),
                "inputs": inputs,
            }
        )
    return candidates, limitations


def _investigation_has_evidence(investigation: object) -> bool:
    evidence_fields = (
        "evidence",
        "related_alert_ids",
        "alert_ids",
        "rule_evidence",
        "ip_history",
        "previous_alerts",
        "login_attempts",
        "related_connections",
    )
    return any(_get(investigation, name, []) for name in evidence_fields)


def risk_assessment_agent(
    incident: Mapping[str, Any] | object,
    investigation: Mapping[str, Any] | object,
    threat_analysis: Mapping[str, Any] | object,
    mitre_mapping: Mapping[str, Any] | object | None,
) -> RiskAssessmentResult:
    """Assess risk without replacing detector scores or adding a new formula."""

    limitations: list[str] = []
    incident_score_value = _get(incident, "risk_score")
    incident_score = _valid_score(incident_score_value)
    if incident_score_value is not None and incident_score is None:
        limitations.append("The incident's stored risk score is invalid.")

    events_value = _get(incident, "events", [])
    events = list(events_value) if isinstance(events_value, (list, tuple)) else []
    candidates, event_limitations = _event_candidates(events)
    limitations.extend(event_limitations)

    scored_candidates = [item for item in candidates if item["score"] is not None]
    chosen_candidate: dict[str, Any] | None = None
    if incident_score is not None:
        chosen_candidate = next(
            (
                item
                for item in scored_candidates
                if item["stored_score"] == incident_score
                or item["score"] == incident_score
            ),
            None,
        )
        if chosen_candidate is None and scored_candidates:
            chosen_candidate = max(scored_candidates, key=lambda item: item["score"])
        risk_score = incident_score
        score_source = "incident"
    elif scored_candidates:
        chosen_candidate = max(scored_candidates, key=lambda item: item["score"])
        risk_score = chosen_candidate["score"]
        score_source = (
            "event"
            if chosen_candidate["stored_score"] is not None
            else "existing risk formula"
        )
        if score_source == "existing risk formula":
            limitations.append(
                "No stored detection risk score was available; the score was "
                "recomputed from complete stored detector inputs."
            )
    else:
        risk_score = None
        score_source = "unavailable"
        limitations.append(
            "No valid stored detection risk score or complete set of detector "
            "inputs was available."
        )

    severity_value = _get(incident, "severity")
    severity = severity_value if isinstance(severity_value, str) and severity_value else None
    if severity is None and chosen_candidate is not None:
        event_severity = chosen_candidate["event"].get("severity")
        if isinstance(event_severity, str) and event_severity:
            severity = event_severity
        elif chosen_candidate["recomputed"] is not None:
            severity = chosen_candidate["recomputed"]["severity"]

    selected_event = chosen_candidate["event"] if chosen_candidate else {}
    detection_confidence = _valid_probability(selected_event.get("confidence"))
    if detection_confidence is None and chosen_candidate:
        ml = _mapping(_mapping(selected_event.get("evidence")).get("ml"))
        detection_confidence = _valid_probability(ml.get("confidence"))
    if detection_confidence is None:
        limitations.append(
            "Detection confidence was unavailable; threat-analysis confidence was "
            "not substituted."
        )

    risk_factors: list[str] = []
    if risk_score is not None:
        risk_factors.append(
            f"The {score_source} risk score is {risk_score:g}/100"
            + (f" ({severity})" if severity else "")
            + "."
        )
    if chosen_candidate:
        inputs = chosen_candidate["inputs"]
        event = chosen_candidate["event"]
        if inputs:
            risk_factors.append(
                "Stored detector inputs: "
                f"rule severity {inputs['rule_severity']:g}/100, "
                f"classifier confidence {inputs['classifier_confidence']:g}, "
                f"anomaly score {inputs['anomaly_score']:g}, "
                f"historical/correlated source-event count "
                f"{inputs['historical_count']}, and asset criticality "
                f"{inputs['asset_criticality']:g}."
            )
        rules = _mapping(_mapping(event.get("evidence")).get("rules"))
        rule_names = [
            item.get("name")
            for item in rules.get("rules", [])
            if isinstance(item, Mapping) and item.get("name")
        ]
        if rule_names:
            risk_factors.append(
                "The detection engine recorded rule evidence: "
                + ", ".join(sorted(set(rule_names)))
                + "."
            )
        elif event.get("rule_hits"):
            rule_names = [
                item.get("name")
                for item in event["rule_hits"]
                if isinstance(item, Mapping) and item.get("name")
            ]
            if rule_names:
                risk_factors.append(
                    "The detection engine recorded rule evidence: "
                    + ", ".join(sorted(set(rule_names)))
                    + "."
                )
        if chosen_candidate["recomputed"] is not None and incident_score is not None:
            recomputed_score = chosen_candidate["recomputed"]["risk_score"]
            if recomputed_score != incident_score:
                limitations.append(
                    f"Stored incident risk {incident_score:g} differs from the "
                    f"selected event's formula recomputation {recomputed_score}; "
                    "the stored incident score was preserved."
                )

    attack_type = _get(threat_analysis, "attack_type")
    if isinstance(attack_type, str) and attack_type:
        risk_factors.append(
            f"The threat analysis retained the detector classification "
            f"{attack_type}; no additional score was added for this label."
        )

    mapping_status = _get(mitre_mapping, "mapping_status")
    technique_id = _get(mitre_mapping, "technique_id")
    if mapping_status in {"mapped", "partially_mapped"} and technique_id:
        risk_factors.append(
            f"ATT&CK reference {technique_id} is contextual only and did not "
            "increase the risk score."
        )
    else:
        limitations.append(
            "A supported MITRE ATT&CK mapping was unavailable; mapping status "
            "did not affect the score."
        )

    if not _investigation_has_evidence(investigation):
        limitations.append(
            "Investigation evidence was unavailable; risk attribution is limited."
        )
    if limitations:
        risk_factors.extend(limitations)

    if risk_score is None:
        summary = (
            "Risk could not be quantified because no valid stored score or complete "
            "set of original detector inputs was available."
        )
    else:
        summary = f"Risk assessment retained a score of {risk_score:g}/100"
        if severity:
            summary += f" ({severity})"
        summary += "."
        if detection_confidence is not None:
            summary += (
                f" Detection confidence was {detection_confidence:.2f}; this is "
                "reported separately from risk severity."
            )
        if limitations:
            summary += " Limitations: " + " ".join(limitations)

    return RiskAssessmentResult(
        risk_score=risk_score,
        severity=severity,
        confidence=detection_confidence,
        risk_factors=risk_factors,
        assessment_summary=summary,
    )
