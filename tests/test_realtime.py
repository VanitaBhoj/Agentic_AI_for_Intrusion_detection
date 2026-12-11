import time

import pytest
from fastapi.testclient import TestClient

from src import main, realtime
from src.main import app


@pytest.fixture
def replay_csv(tmp_path):
    path = tmp_path / "replay.csv"
    path.write_text(
        "Fwd Packet Length Max,Fwd Packet Length Mean,"
        "Fwd Packet Length Std,Bwd Packet Length Std,label_num\n"
        + "10,5,1,1,0\n" * 20,
        encoding="utf-8",
    )
    return path


@pytest.fixture(autouse=True)
def isolate_stream(monkeypatch):
    monkeypatch.setattr(main, "initialize_database", lambda: None)
    monkeypatch.setattr(realtime, "initialize_database", lambda: None)
    monkeypatch.setattr(realtime, "prune_old_events", lambda: None)
    monkeypatch.setattr(realtime, "incident_has_investigation", lambda _: False)
    realtime.hub.task = None
    realtime.hub.clients.clear()
    realtime.hub._last_investigation = 0.0
    realtime.hub.status.update(
        {
            "running": False,
            "processed": 0,
            "attacks": 0,
            "unique_ips": 0,
            "last_source_ip": None,
            "last_prediction": None,
            "error": None,
        }
    )

    events = []

    def fake_predict(features, metadata):
        assert set(features) == {
            "fwd_packet_length_max",
            "fwd_packet_length_mean",
            "fwd_packet_length_std",
            "bwd_packet_length_std",
        }
        return {
            "event_id": f"event-{len(events)}",
            "prediction": "BENIGN",
            "attack_type": None,
            "risk_score": 5,
            "severity": "LOW",
            "incident_id": None,
            **metadata,
        }

    def fake_save(event, **_kwargs):
        events.append(event)
        return event

    monkeypatch.setattr(realtime, "predict_traffic", fake_predict)
    monkeypatch.setattr(realtime, "save_detection_event", fake_save)
    yield events


def _wait_until_stopped(client, timeout=3):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = client.get("/stream/status").json()
        if not status["running"]:
            return status
        time.sleep(0.01)
    raise AssertionError("CSV replay did not stop before the timeout.")


def test_csv_replay_starts_and_finishes_successfully(replay_csv, isolate_stream):
    with TestClient(app) as client:
        started = client.post(
            "/stream/start",
            json={"rate": 100000, "limit": 1, "csv_path": str(replay_csv)},
        )
        assert started.status_code == 200
        assert started.json()["running"] is True
        assert started.json()["task_active"] is True

        finished = _wait_until_stopped(client)

    assert finished["processed"] == 1
    assert finished["task_active"] is False
    assert finished["error"] is None
    assert len(isolate_stream) == 1


def test_duplicate_start_returns_conflict_without_creating_another_task(replay_csv):
    with TestClient(app) as client:
        started = client.post(
            "/stream/start",
            json={"rate": 1, "limit": 20, "csv_path": str(replay_csv)},
        )
        assert started.status_code == 200
        task = realtime.hub.task

        duplicate = client.post(
            "/stream/start",
            json={"rate": 1, "limit": 20, "csv_path": str(replay_csv)},
        )

        assert duplicate.status_code == 409
        assert duplicate.json()["detail"] == "Stream is already running."
        assert realtime.hub.task is task
        assert client.get("/stream/status").json()["task_active"] is True

        stopped = client.post("/stream/stop")

    assert stopped.status_code == 200
    assert stopped.json()["running"] is False
    assert task.done()
    assert realtime.hub.task is None


def test_status_endpoint_reconciles_running_flag_with_task_lifecycle(replay_csv):
    with TestClient(app) as client:
        started = client.post(
            "/stream/start",
            json={"rate": 1, "limit": 20, "csv_path": str(replay_csv)},
        )
        assert started.status_code == 200

        realtime.hub.status["running"] = False
        active_status = client.get("/stream/status").json()
        assert active_status["running"] is True
        assert active_status["task_active"] is True

        client.post("/stream/stop")
        realtime.hub.status["running"] = True
        stopped_status = client.get("/stream/status").json()

    assert stopped_status["running"] is False
    assert stopped_status["task_active"] is False


def test_replay_can_start_again_after_clean_stop(replay_csv):
    with TestClient(app) as client:
        first = client.post(
            "/stream/start",
            json={"rate": 1, "limit": 20, "csv_path": str(replay_csv)},
        )
        assert first.status_code == 200
        stopped = client.post("/stream/stop")
        assert stopped.status_code == 200
        assert stopped.json()["running"] is False

        restarted = client.post(
            "/stream/start",
            json={"rate": 100000, "limit": 1, "csv_path": str(replay_csv)},
        )
        assert restarted.status_code == 200
        assert restarted.json()["running"] is True
        finished = _wait_until_stopped(client)

    assert finished["processed"] == 1
    assert finished["error"] is None


def test_replay_startup_failure_resets_state_and_allows_retry(
    replay_csv, monkeypatch
):
    original_initialize = realtime.initialize_database
    fail_once = True

    def initialize_once():
        nonlocal fail_once
        if fail_once:
            fail_once = False
            raise RuntimeError("database initialization failed")
        original_initialize()

    monkeypatch.setattr(realtime, "initialize_database", initialize_once)

    with TestClient(app) as client:
        started = client.post(
            "/stream/start",
            json={"rate": 100000, "limit": 1, "csv_path": str(replay_csv)},
        )
        assert started.status_code == 200
        failed = _wait_until_stopped(client)
        assert failed["error"] == "database initialization failed"
        assert realtime.hub.task.done()

        restarted = client.post(
            "/stream/start",
            json={"rate": 100000, "limit": 1, "csv_path": str(replay_csv)},
        )
        assert restarted.status_code == 200
        finished = _wait_until_stopped(client)

    assert finished["error"] is None
    assert finished["processed"] == 1


def test_websocket_connects_and_receives_initial_status():
    with TestClient(app) as client:
        with client.websocket_connect("/ws/alerts") as socket:
            status = socket.receive_json()
            assert status["type"] == "status"
            assert status["running"] is False
            assert status["task_active"] is False
            assert len(realtime.hub.clients) == 1

    assert realtime.hub.clients == []
