"""Near-real-time CICIDS2017 replay covering every source IP."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

import pandas as pd
from fastapi import WebSocket

from src.agents.workflow import run_investigation_workflow

from src.cicids import (
    MULTICLASS_CSV,
    dest_ip_for_label,
    dest_port_for_label,
    label_from_num,
    source_ip_for_row,
)
from src.config import STREAM_RATE
from src.database import (
    incident_has_investigation,
    initialize_database,
    prune_old_events,
    save_detection_event,
)
from src.inference import predict_traffic

COLUMN_MAP = {
    "Fwd Packet Length Max": "fwd_packet_length_max",
    "Fwd Packet Length Mean": "fwd_packet_length_mean",
    "Fwd Packet Length Std": "fwd_packet_length_std",
    "Bwd Packet Length Std": "bwd_packet_length_std",
}


class StreamHub:
    def __init__(self):
        self.clients: list[WebSocket] = []
        self.task: asyncio.Task | None = None
        self.status = {
            "running": False,
            "processed": 0,
            "attacks": 0,
            "unique_ips": 0,
            "last_source_ip": None,
            "last_prediction": None,
            "dataset": str(MULTICLASS_CSV),
            "error": None,
        }
        self._last_investigation = 0.0

    def status_snapshot(self) -> dict:
        task_active = self.task is not None and not self.task.done()
        self.status["running"] = task_active
        return {**self.status, "task_active": task_active}

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.clients.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.clients:
            self.clients.remove(ws)

    async def broadcast(self, payload: dict):
        dead = []
        message = json.dumps(payload)
        for client in self.clients:
            try:
                await client.send_text(message)
            except Exception:
                dead.append(client)
        for client in dead:
            self.disconnect(client)


hub = StreamHub()


def _row_features(row: pd.Series) -> dict:
    return {
        "fwd_packet_length_max": float(row.get("fwd_packet_length_max", 0) or 0),
        "fwd_packet_length_mean": float(row.get("fwd_packet_length_mean", 0) or 0),
        "fwd_packet_length_std": float(row.get("fwd_packet_length_std", 0) or 0),
        "bwd_packet_length_std": float(row.get("bwd_packet_length_std", 0) or 0),
    }


async def _process_row(index: int, row: pd.Series):
    label = label_from_num(row.get("label_num", 0))
    source_ip = source_ip_for_row(index)
    dest_ip = dest_ip_for_label(label)
    dest_port = dest_port_for_label(label)
    result = predict_traffic(
        _row_features(row),
        {
            "source_ip": source_ip,
            "dest_ip": dest_ip,
            "dest_port": dest_port,
            "protocol": "TCP",
            "asset_id": "web-01" if dest_port in {80, 443, 8080} else "vpn-01",
        },
    )
    persist = result["prediction"] == "ATTACK" or index % 5 == 0
    save_detection_event(result, write_audit=result["prediction"] == "ATTACK", persist_event=persist)

    hub.status["processed"] += 1
    hub.status["unique_ips"] = min(hub.status["processed"], 65536)
    hub.status["last_source_ip"] = source_ip
    hub.status["last_prediction"] = result["prediction"]
    if result["prediction"] == "ATTACK":
        hub.status["attacks"] += 1

    slim = {
        "type": "alert",
        "event_id": result["event_id"],
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "prediction": result["prediction"],
        "attack_type": result.get("attack_type"),
        "risk_score": result["risk_score"],
        "severity": result["severity"],
        "incident_id": result.get("incident_id"),
        "processed": hub.status["processed"],
        "attacks": hub.status["attacks"],
        "unique_ips": hub.status["unique_ips"],
    }
    await hub.broadcast(slim)

    if (
        result["prediction"] == "ATTACK"
        and result.get("incident_id")
        and result["risk_score"] >= 60
        and not incident_has_investigation(result["incident_id"])
        and (time.time() - hub._last_investigation) >= 2
    ):
        try:
            run_investigation_workflow(result["incident_id"])
            hub._last_investigation = time.time()
        except Exception:
            pass

    if hub.status["processed"] % 400 == 0:
        prune_old_events()


async def _run_stream(csv_path: Path, rate: float, limit: int | None):
    try:
        initialize_database()
        delay = 1.0 / max(rate, 1.0)
        seen = 0
        for chunk in pd.read_csv(csv_path, chunksize=2048):
            chunk = chunk.rename(columns=COLUMN_MAP)
            for row in chunk.itertuples(index=False):
                if limit is not None and seen >= limit:
                    hub.status["running"] = False
                    await hub.broadcast({"type": "status", **hub.status, "finished": True})
                    return
                series = pd.Series(row._asdict())
                await _process_row(seen, series)
                seen += 1
                await asyncio.sleep(delay)
        hub.status["running"] = False
        await hub.broadcast({"type": "status", **hub.status, "finished": True})
    except asyncio.CancelledError:
        hub.status["running"] = False
        await hub.broadcast({"type": "status", **hub.status, "stopped": True})
        raise
    except Exception as exc:
        hub.status["running"] = False
        hub.status["error"] = str(exc)
        await hub.broadcast({"type": "error", "error": str(exc)})
    finally:
        hub.status["running"] = False


async def start_stream(
    rate: float | None = None,
    limit: int | None = None,
    csv_path: str | None = None,
) -> dict:
    if hub.task and not hub.task.done():
        raise RuntimeError("Stream is already running.")

    path = Path(csv_path) if csv_path else MULTICLASS_CSV
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")

    loop = asyncio.get_running_loop()
    hub.status.update(
        {
            "running": True,
            "error": None,
            "dataset": str(path),
            "processed": 0,
            "attacks": 0,
            "unique_ips": 0,
            "last_source_ip": None,
            "last_prediction": None,
        }
    )
    replay_task = _run_stream(
        path, rate if rate is not None else STREAM_RATE, limit
    )
    try:
        hub.task = loop.create_task(replay_task)
    except Exception as exc:
        replay_task.close()
        hub.task = None
        hub.status["running"] = False
        hub.status["error"] = str(exc)
        raise
    return hub.status_snapshot()


async def stop_stream() -> dict:
    task = hub.task
    if task and not task.done():
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    if hub.task is task:
        hub.task = None
    hub.status["running"] = False
    return hub.status_snapshot()
