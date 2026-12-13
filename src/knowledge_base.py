from __future__ import annotations

import json

from src.cicids import family_of
from src.config import KNOWLEDGE_DIR


def _load(name: str) -> dict:
    path = KNOWLEDGE_DIR / name
    return json.loads(path.read_text(encoding="utf-8"))


def get_attack_mapping(attack_type: str | None) -> dict:
    catalog = _load("mitre_attack.json")
    if not attack_type:
        return {
            "tactic": "Unknown",
            "tactic_id": None,
            "technique_id": None,
            "technique": None,
            "summary": "No attack class was assigned.",
        }
    if attack_type in catalog:
        return catalog[attack_type]
    family = family_of(attack_type)
    if family and family in catalog:
        return catalog[family]
    return {
        "tactic": "Unknown",
        "tactic_id": None,
        "technique_id": None,
        "technique": None,
        "summary": f"No ATT&CK mapping is defined for {attack_type}.",
    }


def get_playbook(attack_type: str | None) -> dict:
    playbooks = _load("playbooks.json")
    if attack_type and attack_type in playbooks:
        return playbooks[attack_type]
    family = family_of(attack_type)
    if family and family in playbooks:
        return playbooks[family]
    return playbooks["default"]


ASSET_CATALOG = {
    "web-01": {"name": "Public web server", "criticality": 0.8, "owner": "AppOps"},
    "db-01": {"name": "Customer database", "criticality": 0.95, "owner": "DataOps"},
    "vpn-01": {"name": "Remote access gateway", "criticality": 0.7, "owner": "NetOps"},
    "ws-14": {"name": "Analyst workstation", "criticality": 0.4, "owner": "SOC"},
}


def get_asset_context(asset_id: str | None, dest_port: int | None = None) -> dict:
    if asset_id and asset_id in ASSET_CATALOG:
        return {"asset_id": asset_id, **ASSET_CATALOG[asset_id]}
    if dest_port in {80, 443, 8080}:
        return {"asset_id": asset_id, "name": "Web service", "criticality": 0.7, "owner": "AppOps"}
    if dest_port in {22, 3389}:
        return {"asset_id": asset_id, "name": "Remote access service", "criticality": 0.75, "owner": "IT"}
    return {"asset_id": asset_id, "name": "Unknown asset", "criticality": 0.4, "owner": "SOC"}
