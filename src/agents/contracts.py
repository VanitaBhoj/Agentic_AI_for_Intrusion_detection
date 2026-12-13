"""Shared dataclass contracts for the multi-agent IDS workflow."""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from typing import Any, Mapping, TypeVar


_Contract = TypeVar("_Contract", bound="_SerializableContract")


def _validate_probability(value: float | None, field_name: str) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a number between 0 and 1.")
    if not math.isfinite(value) or not 0 <= value <= 1:
        raise ValueError(f"{field_name} must be between 0 and 1.")


def _validate_score(value: float | None, field_name: str) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a number between 0 and 100.")
    if not math.isfinite(value) or not 0 <= value <= 100:
        raise ValueError(f"{field_name} must be between 0 and 100.")


@dataclass
class _SerializableContract:
    """Base behavior shared by contracts without external serialization tools."""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(
        cls: type[_Contract], data: Mapping[str, Any]
    ) -> _Contract:
        return cls(**dict(data))


@dataclass
class AgentEvidence(_SerializableContract):
    evidence_id: str
    evidence_type: str
    description: str
    source: str
    timestamp: str
    confidence: float | None = None

    def __post_init__(self) -> None:
        _validate_probability(self.confidence, "confidence")


@dataclass
class InvestigationResult(_SerializableContract):
    incident_id: str
    source_ip: str | None = None
    destination_ip: str | None = None
    evidence: list[AgentEvidence] = field(default_factory=list)
    related_alert_ids: list[str] = field(default_factory=list)
    asset_context: dict[str, Any] = field(default_factory=dict)
    investigation_summary: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> InvestigationResult:
        payload = dict(data)
        payload["evidence"] = [
            item if isinstance(item, AgentEvidence) else AgentEvidence.from_dict(item)
            for item in payload.get("evidence", [])
        ]
        return cls(**payload)


@dataclass
class ThreatAnalysisResult(_SerializableContract):
    attack_type: str | None = None
    attack_description: str | None = None
    confidence: float | None = None
    evidence_ids: list[str] = field(default_factory=list)
    indicators: list[str] = field(default_factory=list)
    analysis_summary: str | None = None

    def __post_init__(self) -> None:
        _validate_probability(self.confidence, "confidence")


@dataclass
class MitreMappingResult(_SerializableContract):
    tactic_id: str | None = None
    tactic_name: str | None = None
    technique_id: str | None = None
    technique_name: str | None = None
    justification: str | None = None
    confidence: float | None = None
    evidence_ids: list[str] = field(default_factory=list)
    mapping_status: str = "unknown"

    def __post_init__(self) -> None:
        _validate_probability(self.confidence, "confidence")


@dataclass
class RiskAssessmentResult(_SerializableContract):
    risk_score: float | None = None
    severity: str | None = None
    confidence: float | None = None
    risk_factors: list[str] = field(default_factory=list)
    assessment_summary: str | None = None

    def __post_init__(self) -> None:
        _validate_score(self.risk_score, "risk_score")
        _validate_probability(self.confidence, "confidence")


@dataclass
class ResponseRecommendation(_SerializableContract):
    incident_id: str
    playbook_id: str | None = None
    recommended_actions: list[str] = field(default_factory=list)
    action_rationales: list[dict[str, str]] = field(default_factory=list)
    disruptive_actions: list[str] = field(default_factory=list)
    non_disruptive_actions: list[str] = field(default_factory=list)
    disruptive: bool | None = None
    requires_approval: bool | None = None
    status: str = "NOT_ASSESSED"
    risk_level: str | None = None
    execution_status: str = "NOT_EXECUTED"
    simulation_result: dict[str, Any] | None = None
    rationale: str | None = None


@dataclass
class IncidentReport(_SerializableContract):
    report_id: str
    incident_id: str
    generated_at: str
    executive_summary: str | None = None
    incident_information: dict[str, Any] = field(default_factory=dict)
    detection_details: dict[str, Any] = field(default_factory=dict)
    investigation_findings: dict[str, Any] = field(default_factory=dict)
    incident_timeline: list[dict[str, Any]] = field(default_factory=list)
    attack_details: ThreatAnalysisResult | None = None
    mitre_mapping: MitreMappingResult | None = None
    risk_assessment: RiskAssessmentResult | None = None
    response_details: ResponseRecommendation | None = None
    human_approval_history: list[dict[str, Any]] = field(default_factory=list)
    evidence_references: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> IncidentReport:
        payload = dict(data)
        if payload.get("attack_details") is not None and not isinstance(
            payload["attack_details"], ThreatAnalysisResult
        ):
            payload["attack_details"] = ThreatAnalysisResult.from_dict(
                payload["attack_details"]
            )
        if payload.get("mitre_mapping") is not None and not isinstance(
            payload["mitre_mapping"], MitreMappingResult
        ):
            payload["mitre_mapping"] = MitreMappingResult.from_dict(
                payload["mitre_mapping"]
            )
        if payload.get("risk_assessment") is not None and not isinstance(
            payload["risk_assessment"], RiskAssessmentResult
        ):
            payload["risk_assessment"] = RiskAssessmentResult.from_dict(
                payload["risk_assessment"]
            )
        if payload.get("response_details") is not None and not isinstance(
            payload["response_details"], ResponseRecommendation
        ):
            payload["response_details"] = ResponseRecommendation.from_dict(
                payload["response_details"]
            )
        return cls(**payload)


@dataclass
class AgentWorkflowContext(_SerializableContract):
    incident_id: str
    investigation: InvestigationResult | None = None
    threat_analysis: ThreatAnalysisResult | None = None
    mitre_mapping: MitreMappingResult | None = None
    risk_assessment: RiskAssessmentResult | None = None
    response: ResponseRecommendation | None = None
    report: IncidentReport | None = None
    completed_stages: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AgentWorkflowContext:
        payload = dict(data)
        converters = {
            "investigation": InvestigationResult,
            "threat_analysis": ThreatAnalysisResult,
            "mitre_mapping": MitreMappingResult,
            "risk_assessment": RiskAssessmentResult,
            "response": ResponseRecommendation,
            "report": IncidentReport,
        }
        for field_name, contract_type in converters.items():
            value = payload.get(field_name)
            if value is not None and not isinstance(value, contract_type):
                payload[field_name] = contract_type.from_dict(value)
        return cls(**payload)
