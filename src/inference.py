from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

import numpy as np
import pandas as pd

from src.cicids import family_of
from src.config import MODELS_DIR
from src.database import count_recent_source_events
from src.features import FEATURES
from src.knowledge_base import get_asset_context
from src.risk import compute_risk_score
from src.rules import evaluate_rules

__all__ = ["FEATURES", "predict_traffic", "load_models"]

_models: dict | None = None


def load_models() -> dict:
    global _models
    if _models is not None:
        return _models

    try:
        import joblib

        binary_path = MODELS_DIR / "binary_best.joblib"
        if not binary_path.exists():
            binary_path = MODELS_DIR / "rf_binary.joblib"
        multi_path = MODELS_DIR / "multiclass_best.joblib"
        if not multi_path.exists():
            multi_path = MODELS_DIR / "rf_multiclass.joblib"

        _models = {
            "available": True,
            "binary": joblib.load(binary_path),
            "multiclass": joblib.load(multi_path),
            "label_encoder": joblib.load(MODELS_DIR / "label_encoder.joblib"),
            "anomaly": joblib.load(MODELS_DIR / "isolation_forest.joblib"),
        }
    except Exception:
        _models = {"available": False}
    return _models


def reload_models() -> dict:
    global _models
    _models = None
    return load_models()


def _vector(features: dict) -> pd.DataFrame:
    missing = [name for name in FEATURES if name not in features]
    extra = [name for name in features if name not in FEATURES]
    if missing:
        raise ValueError(f"Missing {len(missing)} features: {missing}")
    payload = {name: features[name] for name in FEATURES}
    if extra:
        # Context-only keys are ignored; model uses the reduced CICIDS set.
        pass
    try:
        values = [float(payload[name]) for name in FEATURES]
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("All feature values must be numeric.") from exc
    if not np.isfinite(values).all():
        raise ValueError("Feature values must be finite numbers.")
    return pd.DataFrame([values], columns=FEATURES)


def extract_model_features(raw: dict) -> dict:
    return {name: float(raw.get(name, 0) or 0) for name in FEATURES}


def _ml_predict(row: pd.DataFrame) -> dict:
    models = load_models()
    if not models.get("available"):
        return {
            "binary_label": 0,
            "confidence": 0.5,
            "attack_type": None,
            "anomaly_score": 0.0,
            "model_available": False,
        }

    binary_prediction = int(models["binary"].predict(row)[0])
    probabilities = models["binary"].predict_proba(row)[0]
    class_positions = list(models["binary"].classes_)
    confidence = float(probabilities[class_positions.index(binary_prediction)])

    attack_type = None
    if binary_prediction == 1:
        class_id = int(models["multiclass"].predict(row)[0])
        attack_type = str(models["label_encoder"].inverse_transform([class_id])[0])
        if attack_type == "BENIGN":
            attack_type = None
            binary_prediction = 0

    anomaly_raw = models["anomaly"].decision_function(row)[0]
    anomaly_score = float(1 / (1 + np.exp(anomaly_raw)))

    return {
        "binary_label": binary_prediction,
        "confidence": confidence,
        "attack_type": attack_type,
        "anomaly_score": round(anomaly_score, 4),
        "model_available": True,
    }


def predict_traffic(features: dict, context: dict | None = None) -> dict:
    context = context or {}
    model_features = extract_model_features(features)
    row = _vector(model_features)
    ml = _ml_predict(row)
    rules = evaluate_rules(features, context)

    attack_type = ml["attack_type"] or rules.get("suggested_type")
    predicted_attack = bool(
        ml["binary_label"] == 1 or rules["matched"] or ml["anomaly_score"] >= 0.78
    )

    if not ml["model_available"] and rules["matched"]:
        predicted_attack = True
        attack_type = rules["suggested_type"]

    if not predicted_attack:
        attack_type = None

    family = family_of(attack_type) if predicted_attack else None
    asset = get_asset_context(context.get("asset_id"), context.get("dest_port"))
    historical_count = count_recent_source_events(context.get("source_ip"))
    risk = compute_risk_score(
        rule_severity=rules["severity"],
        classifier_confidence=ml["confidence"],
        anomaly_score=ml["anomaly_score"],
        historical_count=historical_count,
        correlated_events=historical_count,
        asset_criticality=asset["criticality"],
        predicted_attack=predicted_attack,
    )

    evidence = {
        "rules": rules,
        "ml": {
            "model_available": ml["model_available"],
            "binary_label": ml["binary_label"],
            "confidence": round(ml["confidence"], 4),
            "attack_type": ml["attack_type"],
            "anomaly_score": ml["anomaly_score"],
        },
        "risk_components": risk["components"],
        "asset": asset,
        "historical_count": historical_count,
        "attack_family": family,
    }

    return {
        "event_id": str(uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": context.get("source_ip"),
        "dest_ip": context.get("dest_ip"),
        "dest_port": context.get("dest_port") or int(float(features.get("destination_port", 0) or 0)),
        "protocol": context.get("protocol", "TCP"),
        "asset_id": context.get("asset_id"),
        "prediction": "ATTACK" if predicted_attack else "BENIGN",
        "binary_label": 1 if predicted_attack else 0,
        "attack_type": attack_type,
        "confidence": round(float(ml["confidence"]), 4),
        "anomaly_score": ml["anomaly_score"],
        "risk_score": risk["risk_score"],
        "severity": risk["severity"],
        "rule_hits": rules["rules"],
        "evidence": evidence,
    }
