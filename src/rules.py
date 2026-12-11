"""Deterministic indicators using available CICIDS features plus replay context."""

from __future__ import annotations


def evaluate_rules(features: dict, context: dict | None = None) -> dict:
    context = context or {}
    fired: list[dict] = []

    dest_port = int(float(context.get("dest_port") or features.get("destination_port") or 0))
    fwd_max = float(features.get("fwd_packet_length_max", 0) or 0)
    fwd_mean = float(features.get("fwd_packet_length_mean", 0) or 0)
    fwd_std = float(features.get("fwd_packet_length_std", 0) or 0)
    bwd_std = float(features.get("bwd_packet_length_std", 0) or 0)
    syn = float(features.get("syn_flag_count", 0) or 0)
    ack = float(features.get("ack_flag_count", 0) or 0)
    packets_s = float(features.get("flow_packets_s", 0) or 0)
    bytes_s = float(features.get("flow_bytes_s", 0) or 0)
    duration = float(features.get("flow_duration", 0) or 0)
    fwd = float(features.get("total_fwd_packets", 0) or 0)
    bwd = float(features.get("total_bwd_packets", 0) or 0)

    if syn >= 8 and ack <= 1 and duration and duration < 2_000_000:
        fired.append(
            {
                "rule_id": "R-SCAN-01",
                "name": "Repeated unanswered SYN activity",
                "severity": 80,
                "suggested_type": "PortScan",
            }
        )

    if packets_s >= 20_000 or bytes_s >= 5_000_000:
        fired.append(
            {
                "rule_id": "R-DOS-01",
                "name": "Abnormally high flow rate",
                "severity": 90,
                "suggested_type": "DDoS",
            }
        )

    if dest_port in {22, 23, 3389, 21} and fwd >= 30 and bwd <= 3:
        fired.append(
            {
                "rule_id": "R-AUTH-01",
                "name": "Repeated remote-access connection attempts",
                "severity": 75,
                "suggested_type": "BruteForce",
            }
        )

    if fwd_mean < 20 and fwd_std < 15 and fwd_max > 0 and bwd_std < 20:
        fired.append(
            {
                "rule_id": "R-SCAN-02",
                "name": "Tiny, low-variance packet lengths",
                "severity": 55,
                "suggested_type": "PortScan",
            }
        )

    if fwd_max >= 1400 and fwd_std >= 400 and bwd_std >= 200:
        fired.append(
            {
                "rule_id": "R-DOS-02",
                "name": "Highly variable oversized forward packets",
                "severity": 70,
                "suggested_type": "DoS",
            }
        )

    if dest_port == 443 and fwd_max >= 1200 and fwd_std >= 300:
        fired.append(
            {
                "rule_id": "R-TLS-01",
                "name": "Oversized TLS-like payload pattern",
                "severity": 60,
                "suggested_type": "Heartbleed",
            }
        )

    if not fired:
        return {
            "matched": False,
            "severity": 0,
            "rules": [],
            "suggested_type": None,
        }

    top = max(fired, key=lambda item: item["severity"])
    return {
        "matched": True,
        "severity": top["severity"],
        "rules": fired,
        "suggested_type": top["suggested_type"],
    }
