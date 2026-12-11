from __future__ import annotations

import re
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field
from starlette.responses import Response

from src.agents.contracts import IncidentReport
from src.agents.reporting_agent import (
    refresh_report_approval_history,
    render_report_markdown,
)
from src.agents.workflow import run_investigation_workflow
from src.cicids import MULTICLASS_CSV
from src.database import (
    decide_response,
    get_audit_log,
    get_event_statistics,
    get_incident_audit_log,
    get_incident,
    get_incidents,
    get_ip_activity,
    get_recent_events,
    initialize_database,
    save_detection_event,
)
from src.features import FEATURES
from src.inference import predict_traffic
from src.llm import llm_enabled
from src.realtime import hub, start_stream, stop_stream


@asynccontextmanager
async def lifespan(_app: FastAPI):
    initialize_database()
    yield
    await stop_stream()


app = FastAPI(
    title="Agentic AI IDS API",
    description="Hybrid CICIDS2017 intrusion detection with live replay across all source IPs.",
    version="1.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class TrafficInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    features: dict[str, Any]
    source_ip: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    protocol: str = "TCP"
    asset_id: str | None = None


class ApprovalInput(BaseModel):
    decision: str = Field(description="APPROVED or REJECTED")
    analyst: str = "soc-analyst"


class StreamStartInput(BaseModel):
    rate: float = 80
    limit: int | None = None
    csv_path: str | None = None


@app.get("/")
def root():
    return {
        "status": "running",
        "service": "Agentic AI IDS",
        "dataset": str(MULTICLASS_CSV),
        "agents": [
            "investigation",
            "threat-analysis",
            "mitre-attack",
            "risk-assessment",
            "response",
            "reporting",
        ],
        "llm_enabled": llm_enabled(),
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.get("/stats")
def stats():
    initialize_database()
    return {**get_event_statistics(), "stream": hub.status_snapshot()}


@app.get("/features")
def list_features():
    return {"features": FEATURES}


@app.post("/predict")
def predict(request: TrafficInput):
    initialize_database()
    try:
        result = predict_traffic(
            request.features,
            {
                "source_ip": request.source_ip,
                "dest_ip": request.dest_ip,
                "dest_port": request.dest_port,
                "protocol": request.protocol,
                "asset_id": request.asset_id,
            },
        )
        return save_detection_event(result)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.get("/events")
def list_events(limit: int = 20):
    if not 1 <= limit <= 200:
        raise HTTPException(status_code=422, detail="Limit must be between 1 and 200.")
    events = get_recent_events(limit)
    return {"count": len(events), "events": events}


@app.get("/ips")
def list_ips(limit: int = 100, attacks_only: bool = False):
    return get_ip_activity(limit, attacks_only)


@app.get("/incidents")
def list_incidents(limit: int = 50):
    return {"incidents": get_incidents(limit)}


@app.get("/incidents/{incident_id}")
def read_incident(incident_id: str):
    incident = get_incident(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return incident


def _load_incident_report(incident_id: str) -> IncidentReport:
    incident = get_incident(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")
    report_data = next(
        (
            run.get("report")
            for run in incident.get("agent_runs", [])
            if isinstance(run.get("report"), dict)
        ),
        None,
    )
    if report_data is None:
        raise HTTPException(
            status_code=404,
            detail="No persisted report is available for this incident.",
        )
    try:
        report = IncidentReport.from_dict(report_data)
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=500,
            detail="The persisted incident report is invalid.",
        ) from exc
    return refresh_report_approval_history(
        report,
        incident.get("response_actions", []),
        get_incident_audit_log(incident_id),
        current_incident_status=incident.get("status"),
    )


@app.get("/reports/{incident_id}/download")
def download_incident_report(incident_id: str):
    report = _load_incident_report(incident_id)
    filename_id = re.sub(r"[^A-Za-z0-9._-]+", "_", incident_id).strip("._")
    filename = f"{filename_id or 'incident'}-report.md"
    return Response(
        content=render_report_markdown(report),
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/reports/{incident_id}")
def read_incident_report(incident_id: str):
    return _load_incident_report(incident_id).to_dict()


@app.post("/incidents/{incident_id}/investigate")
def investigate_incident(incident_id: str):
    try:
        return run_investigation_workflow(incident_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/responses/{action_id}/decide")
def decide(action_id: str, request: ApprovalInput):
    try:
        result = decide_response(action_id, request.decision, request.analyst)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if result is None:
        raise HTTPException(status_code=404, detail="Response action not found.")
    return result


@app.get("/audit")
def audit(limit: int = 50):
    return {"entries": get_audit_log(limit)}


@app.post("/stream/start")
async def stream_start(request: StreamStartInput):
    try:
        return await start_stream(
            rate=request.rate,
            limit=request.limit,
            csv_path=request.csv_path,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/stream/stop")
async def stream_stop():
    return await stop_stream()


@app.get("/stream/status")
def stream_status():
    return hub.status_snapshot()


@app.websocket("/ws/alerts")
async def alerts_ws(ws: WebSocket):
    await hub.connect(ws)
    try:
        await ws.send_json({"type": "status", **hub.status_snapshot()})
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        hub.disconnect(ws)
