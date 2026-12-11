"""Deterministic MITRE ATT&CK mapping agent."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from src.agents.contracts import MitreMappingResult
from src.knowledge_base import get_attack_mapping


def _value(payload: Mapping[str, Any] | object, key: str, default: Any = None) -> Any:
    if isinstance(payload, Mapping):
        return payload.get(key, default)
    return getattr(payload, key, default)


def _evidence_ids(investigation: object, threat_analysis: object) -> list[str]:
    identifiers: list[str] = []

    def add(value: Any) -> None:
        if isinstance(value, str) and value and value not in identifiers:
            identifiers.append(value)
        elif isinstance(value, (list, tuple)):
            for item in value:
                add(item)

    add(_value(investigation, "related_alert_ids", []))
    add(_value(investigation, "alert_ids", []))
    add(_value(threat_analysis, "evidence_ids", []))

    evidence = _value(investigation, "evidence", [])
    for item in evidence or []:
        add(_value(item, "evidence_id"))

    return identifiers


def _has_investigation_evidence(investigation: object, evidence_ids: list[str]) -> bool:
    if evidence_ids:
        return True

    evidence_fields = (
        "rule_evidence",
        "ip_history",
        "previous_alerts",
        "login_attempts",
        "related_connections",
    )
    return any(_value(investigation, field, []) for field in evidence_fields)


def mitre_attack_agent(
    investigation: Mapping[str, Any] | object,
    threat_analysis: Mapping[str, Any] | object,
) -> MitreMappingResult:
    """Map a supported attack classification when stored evidence supports it."""

    attack_type = _value(threat_analysis, "attack_type")
    evidence_ids = _evidence_ids(investigation, threat_analysis)
    mapping = get_attack_mapping(attack_type)

    technique_id = mapping.get("technique_id")
    technique_name = mapping.get("technique")
    tactic_name = mapping.get("tactic")
    has_mapping = bool(technique_id and technique_name and tactic_name)
    has_evidence = _has_investigation_evidence(investigation, evidence_ids)

    if not attack_type or not has_mapping or not has_evidence:
        reason = (
            "No ATT&CK mapping was assigned because the attack classification or "
            "supporting investigation evidence is unavailable."
        )
        if attack_type and not has_mapping:
            reason = f"No ATT&CK mapping is defined for {attack_type}."
        return MitreMappingResult(
            justification=reason,
            confidence=0.0,
            evidence_ids=evidence_ids,
            mapping_status="unknown",
        )

    # The current knowledge file has no tactic IDs. Preserve that fact instead
    # of deriving or inventing one from the tactic name.
    mapping_status = "partially_mapped"
    confidence = 0.75
    justification = (
        f"Evidence {', '.join(evidence_ids) or 'from the investigation record'} "
        f"supports mapping {attack_type} to {technique_id} ({technique_name}) "
        f"under the {tactic_name} tactic. The knowledge base does not provide a "
        "tactic ID."
    )

    return MitreMappingResult(
        tactic_id=None,
        tactic_name=tactic_name,
        technique_id=technique_id,
        technique_name=technique_name,
        justification=justification,
        confidence=confidence,
        evidence_ids=evidence_ids,
        mapping_status=mapping_status,
    )
