
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from datetime import datetime, timezone
from uuid import uuid4

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_DIR = PROJECT_ROOT / "models"

binary_model = joblib.load(MODEL_DIR / "rf_binary.joblib")
multiclass_model = joblib.load(MODEL_DIR / "rf_multiclass.joblib")
label_encoder = joblib.load(MODEL_DIR / "label_encoder.joblib")
FEATURES = joblib.load(MODEL_DIR / "feature_names.joblib")



def predict_traffic(features: dict) -> dict:
    """Validate network-flow features and classify traffic."""

    if not isinstance(features, dict):
        raise ValueError("Features must be a JSON object.")

    missing = [f for f in FEATURES if f not in features]
    unexpected = [f for f in features if f not in FEATURES]

    if missing:
        raise ValueError(f"Missing {len(missing)} features: {missing}")

    if unexpected:
        raise ValueError(f"Unexpected {len(unexpected)} features: {unexpected}")

    try:
        values = [float(features[f]) for f in FEATURES]
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("All feature values must be numeric.") from exc

    if not np.isfinite(values).all():
        raise ValueError("Feature values must be finite numbers.")

    row = pd.DataFrame([values], columns=FEATURES)

    binary_prediction = int(binary_model.predict(row)[0])
    probabilities = binary_model.predict_proba(row)[0]

    # Find the probability corresponding to the predicted class.
    class_positions = list(binary_model.classes_)
    confidence = float(probabilities[
        class_positions.index(binary_prediction)
    ])

    if binary_prediction == 1:
        multiclass_prediction = int(multiclass_model.predict(row)[0])
        attack_type = str(
            label_encoder.inverse_transform([multiclass_prediction])[0]
        )
        risk_score = round(100 * confidence)
    else:
        attack_type = None
        risk_score = 0
    if risk_score >= 85:
        severity = "CRITICAL"
    elif risk_score >= 60:
        severity = "HIGH"
    elif risk_score >= 30:
        severity = "MEDIUM"
    else:
        severity = "LOW"
    return {
        "event_id": str(uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "prediction": "ATTACK" if binary_prediction == 1 else "BENIGN",
        "binary_label": binary_prediction,
        "attack_type": attack_type,
        "confidence": round(confidence, 4),
        "risk_score": risk_score,
        "severity": severity,
    }

