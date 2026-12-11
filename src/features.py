"""Features taken from the reduced CICIDS2017 multi-class CSV."""

from __future__ import annotations

FEATURES: list[str] = [
    "fwd_packet_length_max",
    "fwd_packet_length_mean",
    "fwd_packet_length_std",
    "bwd_packet_length_std",
]

FEATURE_ALIASES = {
    "Fwd Packet Length Max": "fwd_packet_length_max",
    "Fwd Packet Length Mean": "fwd_packet_length_mean",
    "Fwd Packet Length Std": "fwd_packet_length_std",
    "Bwd Packet Length Std": "bwd_packet_length_std",
    "Destination Port": "destination_port",
    "Flow Duration": "flow_duration",
    "Total Fwd Packets": "total_fwd_packets",
    "Total Backward Packets": "total_bwd_packets",
    "Flow Bytes/s": "flow_bytes_s",
    "Flow Packets/s": "flow_packets_s",
    "SYN Flag Count": "syn_flag_count",
    "ACK Flag Count": "ack_flag_count",
    "Average Packet Size": "average_packet_size",
}


def normalize_feature_name(name: str) -> str:
    cleaned = " ".join(str(name).strip().split())
    if cleaned in FEATURE_ALIASES:
        return FEATURE_ALIASES[cleaned]
    return cleaned.lower().replace(" ", "_").replace("/", "_")
