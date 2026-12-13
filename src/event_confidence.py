from __future__ import annotations

import math
from collections.abc import Mapping


def latest_classifier_confidence(events: object) -> float | None:
    if not isinstance(events, (list, tuple)) or not events:
        return None
    latest = events[0]
    if not isinstance(latest, Mapping):
        return None

    evidence = latest.get("evidence")
    ml_evidence = evidence.get("ml") if isinstance(evidence, Mapping) else None
    if (
        isinstance(ml_evidence, Mapping)
        and ml_evidence.get("model_available") is False
    ):
        return None

    value = (
        ml_evidence.get("confidence")
        if isinstance(ml_evidence, Mapping) and "confidence" in ml_evidence
        else latest.get("confidence")
    )
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or not 0 <= value <= 1
    ):
        return None
    return round(float(value), 4)
