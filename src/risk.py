from __future__ import annotations

from src.config import RISK_WEIGHTS


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def compute_risk_score(
    *,
    rule_severity: float,
    classifier_confidence: float,
    anomaly_score: float,
    historical_count: int,
    correlated_events: int,
    asset_criticality: float = 0.4,
    predicted_attack: bool = False,
) -> dict:
    """Normalized risk from synopsis equation (4.1)."""

    s = _clamp(rule_severity / 100.0)
    c = _clamp(classifier_confidence if predicted_attack else classifier_confidence * 0.35)
    a = _clamp(anomaly_score)
    h = _clamp(historical_count / 10.0)
    e = _clamp(0.5 * asset_criticality + 0.5 * min(correlated_events / 5.0, 1.0))

    raw = (
        RISK_WEIGHTS["severity"] * s
        + RISK_WEIGHTS["confidence"] * c
        + RISK_WEIGHTS["anomaly"] * a
        + RISK_WEIGHTS["history"] * h
        + RISK_WEIGHTS["context"] * e
    )
    score = int(round(100 * _clamp(raw)))

    if not predicted_attack and not s and a < 0.6:
        score = min(score, 20)

    if score >= 85:
        severity = "CRITICAL"
    elif score >= 60:
        severity = "HIGH"
    elif score >= 30:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return {
        "risk_score": score,
        "severity": severity,
        "components": {
            "S_rule_severity": round(s, 4),
            "C_classifier": round(c, 4),
            "A_anomaly": round(a, 4),
            "H_history": round(h, 4),
            "E_context": round(e, 4),
        },
        "weights": RISK_WEIGHTS,
    }
