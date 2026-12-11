from uuid import uuid4

from src.cicids import source_ip_for_row
from src.database import get_login_attempts, initialize_database, save_detection_event
from src.risk import compute_risk_score
from src.rules import evaluate_rules


def test_tiny_packet_scan_rule_fires():
    result = evaluate_rules(
        {
            "fwd_packet_length_max": 8,
            "fwd_packet_length_mean": 6,
            "fwd_packet_length_std": 1,
            "bwd_packet_length_std": 0,
        }
    )
    assert result["matched"]
    assert result["suggested_type"] == "PortScan"


def test_benign_sized_flow_does_not_fire_length_rules():
    result = evaluate_rules(
        {
            "fwd_packet_length_max": 200,
            "fwd_packet_length_mean": 120,
            "fwd_packet_length_std": 40,
            "bwd_packet_length_std": 35,
        },
        {"dest_port": 443},
    )
    assert result["matched"] is False


def test_risk_score_bounds():
    result = compute_risk_score(
        rule_severity=90,
        classifier_confidence=0.95,
        anomaly_score=0.8,
        historical_count=6,
        correlated_events=4,
        asset_criticality=0.9,
        predicted_attack=True,
    )
    assert 0 <= result["risk_score"] <= 100
    assert result["severity"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def test_auth_telemetry_records_failed_ssh_logins():
    initialize_database()
    save_detection_event(
        {
            "event_id": str(uuid4()),
            "timestamp": "2026-01-01T00:00:00+00:00",
            "source_ip": "10.9.9.9",
            "dest_ip": "192.168.10.22",
            "dest_port": 22,
            "protocol": "TCP",
            "asset_id": "vpn-01",
            "prediction": "ATTACK",
            "binary_label": 1,
            "attack_type": "SSH-Patator",
            "confidence": 0.9,
            "anomaly_score": 0.4,
            "risk_score": 70,
            "severity": "HIGH",
            "rule_hits": [],
            "evidence": {},
        },
        write_audit=False,
    )
    attempts = get_login_attempts("10.9.9.9")
    assert attempts
    assert attempts[0]["service"] == "ssh"
    assert attempts[0]["success"] == 0


def test_unique_source_ips_for_rows():
    ips = {source_ip_for_row(i) for i in range(1000)}
    assert len(ips) == 1000
    assert all(ip.startswith("10.") for ip in ips)
