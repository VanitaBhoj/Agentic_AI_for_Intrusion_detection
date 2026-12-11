"""CICIDS2017 reduced multi-class file used by this project.

The folder at Downloads/dataset/CICIDS2017 Dataset is not the original
80-feature CICFlowMeter export. The usable file is:

  Multi-Class Classification/CICIDS2017.csv
  columns: Fwd Packet Length Max/Mean/Std, Bwd Packet Length Std, label_num

Binary Classification/CICIDS2017.csv is only (label_num, row index) and
cannot be used for detection.

Source IPs are not in the file. The realtime replay assigns a unique
source IP to every row so all flows are monitored.
"""

from __future__ import annotations

from src.config import CICIDS2017_DIR as DEFAULT_DATASET_DIR

MULTICLASS_CSV = DEFAULT_DATASET_DIR / "Multi-Class Classification" / "CICIDS2017.csv"

# label_num frequencies match the published CICIDS2017 class sizes.
LABEL_BY_NUM = {
    0: "BENIGN",
    1: "DoS Hulk",
    2: "PortScan",
    3: "DDoS",
    4: "DoS GoldenEye",
    5: "FTP-Patator",
    6: "SSH-Patator",
    7: "DoS slowloris",
    8: "DoS Slowhttptest",
    9: "Bot",
    10: "Infiltration",
    11: "Heartbleed",
}

FAMILY = {
    "BENIGN": "BENIGN",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
    "FTP-Patator": "BruteForce",
    "SSH-Patator": "BruteForce",
    "Bot": "Bot",
    "Infiltration": "Infiltration",
    "Heartbleed": "Heartbleed",
}

DEST_PORT_BY_LABEL = {
    "BENIGN": 443,
    "DoS Hulk": 80,
    "PortScan": 22,
    "DDoS": 80,
    "DoS GoldenEye": 80,
    "FTP-Patator": 21,
    "SSH-Patator": 22,
    "DoS slowloris": 80,
    "DoS Slowhttptest": 80,
    "Bot": 8080,
    "Infiltration": 443,
    "Heartbleed": 443,
}


def label_from_num(value) -> str:
    try:
        key = int(float(value))
    except (TypeError, ValueError):
        return "BENIGN"
    return LABEL_BY_NUM.get(key, "BENIGN")


def family_of(label: str | None) -> str | None:
    if not label:
        return None
    return FAMILY.get(label, label)


def source_ip_for_row(index: int) -> str:
    """Cycle through every host in 10.0.0.0/16 so all 65,536 IPs are used."""
    n = int(index) % 65536
    return f"10.0.{n >> 8}.{n & 255}"


def dest_ip_for_label(label: str) -> str:
    family = family_of(label) or "BENIGN"
    host = abs(hash(family)) % 250 + 1
    return f"192.168.10.{host}"


def dest_port_for_label(label: str) -> int:
    return DEST_PORT_BY_LABEL.get(label, 443)
