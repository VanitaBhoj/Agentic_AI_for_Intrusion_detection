
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict
from typing import Any

from src.inference import predict_traffic, FEATURES

from src.database import (
    initialize_database,
    save_detection_event,
    get_recent_events,
)
from src.database import (
    initialize_database,
    save_detection_event,
    get_recent_events,
    get_event_statistics,
)

app = FastAPI(
    title="Agentic AI IDS API",
    description="Network traffic classification service",
    version="1.0.0"
)
@app.on_event("startup")
def startup_event():
    initialize_database()

class TrafficInput(BaseModel):
    model_config = ConfigDict(extra="allow")

    features: dict[str, Any]


@app.get("/stats")
def stats():
    return get_event_statistics()


@app.get("/")
def health_check():
    return {
        "status": "running",
        "service": "Agentic AI IDS"
    }


@app.get("/health")
def health():
    return {"status": "healthy"}



@app.post("/predict")
def predict(request: TrafficInput):
    try:
        result = predict_traffic(request.features)
        save_detection_event(result)
        return result
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc)
        ) from exc


@app.get("/events")
def list_events(limit: int = 20):
    if not 1 <= limit <= 100:
        raise HTTPException(
            status_code=422,
            detail="Limit must be between 1 and 100."
        )

    return {
        "count": len(get_recent_events(limit)),
        "events": get_recent_events(limit),
    }
