"""Send sample CICIDS-style flows to the running API."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

API = "http://127.0.0.1:8000"

SAMPLES = [
    {
        "source_ip": "10.0.0.21",
        "dest_ip": "192.168.1.10",
        "dest_port": 443,
        "asset_id": "web-01",
        "features": {
            "fwd_packet_length_max": 200,
            "fwd_packet_length_mean": 150,
            "fwd_packet_length_std": 40,
            "bwd_packet_length_std": 35,
        },
    },
    {
        "source_ip": "203.0.113.44",
        "dest_ip": "192.168.1.10",
        "dest_port": 80,
        "asset_id": "web-01",
        "features": {
            "fwd_packet_length_max": 1500,
            "fwd_packet_length_mean": 900,
            "fwd_packet_length_std": 500,
            "bwd_packet_length_std": 280,
        },
    },
    {
        "source_ip": "198.51.100.17",
        "dest_ip": "10.0.0.8",
        "dest_port": 22,
        "asset_id": "vpn-01",
        "features": {
            "fwd_packet_length_max": 8,
            "fwd_packet_length_mean": 6,
            "fwd_packet_length_std": 1,
            "bwd_packet_length_std": 0,
        },
    },
]


def request(method: str, path: str, payload: dict | None = None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(API + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise SystemExit(f"API {exc.code} on {path}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise SystemExit(
            "Cannot reach the API at http://127.0.0.1:8000. "
            "In another terminal run: python -m uvicorn src.main:app --reload"
        ) from exc


def main():
    health = request("GET", "/health")
    print(f"API {health.get('status', 'ok')}")

    for sample in SAMPLES:
        result = request("POST", "/predict", sample)
        print(
            f"{result['prediction']:7}  risk={result['risk_score']:3}  "
            f"{str(result.get('attack_type') or '-'):12}  "
            f"{result.get('source_ip')}  incident={result.get('incident_id')}"
        )

    incidents = request("GET", "/incidents")
    for incident in incidents.get("incidents", []):
        if incident["status"] in {"OPEN", "INVESTIGATING"}:
            run = request("POST", f"/incidents/{incident['incident_id']}/investigate", {})
            print(
                f"Investigated {incident['incident_id']} -> "
                f"{run['recommendation']['playbook_id']}"
            )


if __name__ == "__main__":
    main()
