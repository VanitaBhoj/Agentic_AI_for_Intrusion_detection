import json

import pytest

from src.agents.contracts import (
    AgentEvidence,
    AgentWorkflowContext,
    IncidentReport,
    InvestigationResult,
    MitreMappingResult,
    ResponseRecommendation,
    RiskAssessmentResult,
    ThreatAnalysisResult,
)


def test_contracts_create_with_defaults_and_optional_values():
    evidence = AgentEvidence(
        evidence_id="ev-1",
        evidence_type="flow",
        description="Suspicious flow",
        source="detection-engine",
        timestamp="2026-12-10T00:00:00Z",
    )
    investigation = InvestigationResult(
        incident_id="inc-1",
        evidence=[evidence],
    )
    analysis = ThreatAnalysisResult()
    mapping = MitreMappingResult()
    risk = RiskAssessmentResult()
    response = ResponseRecommendation(incident_id="inc-1")

    assert investigation.evidence == [evidence]
    assert investigation.related_alert_ids == []
    assert analysis.attack_type is None
    assert mapping.mapping_status == "unknown"
    assert risk.risk_score is None
    assert response.recommended_actions == []
    assert response.requires_approval is None


def test_nested_contracts_serialize_and_deserialize():
    investigation = InvestigationResult(
        incident_id="inc-1",
        source_ip="10.0.0.1",
        evidence=[
            AgentEvidence(
                evidence_id="ev-1",
                evidence_type="rule",
                description="Repeated SYN activity",
                source="rule-engine",
                timestamp="2026-12-10T00:00:00Z",
                confidence=0.9,
            )
        ],
        related_alert_ids=["alert-1"],
    )
    context = AgentWorkflowContext(
        incident_id="inc-1",
        investigation=investigation,
        mitre_mapping=MitreMappingResult(
            technique_id="T1046",
            technique_name="Network Service Discovery",
            mapping_status="mapped",
            confidence=0.8,
            evidence_ids=["ev-1"],
        ),
        completed_stages=["investigation"],
    )

    encoded = context.to_dict()
    json.dumps(encoded)
    restored = AgentWorkflowContext.from_dict(encoded)

    assert restored == context
    assert isinstance(restored.investigation, InvestigationResult)
    assert isinstance(restored.investigation.evidence[0], AgentEvidence)
    assert isinstance(restored.mitre_mapping, MitreMappingResult)


def test_incident_report_round_trip_deserializes_nested_results():
    report = IncidentReport(
        report_id="report-1",
        incident_id="inc-1",
        generated_at="2026-12-10T00:00:00Z",
        attack_details=ThreatAnalysisResult(
            attack_type="PortScan",
            confidence=0.75,
            evidence_ids=["ev-1"],
        ),
        risk_assessment=RiskAssessmentResult(
            risk_score=72,
            severity="HIGH",
            confidence=0.8,
        ),
        response_details=ResponseRecommendation(
            incident_id="inc-1",
            playbook_id="PB-SCAN-01",
            recommended_actions=["Increase monitoring"],
            requires_approval=True,
        ),
    )

    restored = IncidentReport.from_dict(report.to_dict())

    assert restored == report
    assert isinstance(restored.attack_details, ThreatAnalysisResult)
    assert isinstance(restored.risk_assessment, RiskAssessmentResult)
    assert isinstance(restored.response_details, ResponseRecommendation)


@pytest.mark.parametrize(
    "factory",
    [
        lambda: AgentEvidence("id", "type", "description", "source", "now", 1.1),
        lambda: ThreatAnalysisResult(confidence=-0.1),
        lambda: MitreMappingResult(confidence=float("inf")),
        lambda: RiskAssessmentResult(risk_score=101),
        lambda: RiskAssessmentResult(confidence="high"),
    ],
)
def test_invalid_confidence_or_score_values_are_rejected(factory):
    with pytest.raises(ValueError):
        factory()


def test_mutable_defaults_are_independent():
    first = AgentWorkflowContext(incident_id="inc-1")
    second = AgentWorkflowContext(incident_id="inc-2")

    first.completed_stages.append("investigation")
    first.errors.append("temporary failure")

    assert second.completed_stages == []
    assert second.errors == []
