"""Registered investigation tools. Agents cannot reach the OS beyond these."""

from __future__ import annotations

from src.database import (
    get_ip_history,
    get_login_attempts,
    get_previous_alerts,
    get_related_connections,
)
from src.knowledge_base import get_asset_context, get_attack_mapping, get_playbook


def tool_get_ip_history(ip: str | None) -> list[dict]:
    if not ip:
        return []
    return get_ip_history(ip)


def tool_get_previous_alerts(
    ip: str | None,
    exclude_event_ids: list[str] | None = None,
) -> list[dict]:
    if not ip:
        return []
    return get_previous_alerts(ip, exclude_event_ids=exclude_event_ids)


def tool_get_login_attempts(ip: str | None) -> list[dict]:
    if not ip:
        return []
    return get_login_attempts(ip)


def tool_get_related_connections(source_ip: str | None, dest_ip: str | None) -> list[dict]:
    if not source_ip:
        return []
    return get_related_connections(source_ip, dest_ip)


def tool_get_asset_context(asset_id: str | None, dest_port: int | None) -> dict:
    return get_asset_context(asset_id, dest_port)


def tool_get_attack_mapping(attack_type: str | None) -> dict:
    return get_attack_mapping(attack_type)


def tool_get_playbook(attack_type: str | None) -> dict:
    return get_playbook(attack_type)


AVAILABLE_TOOLS = [
    "get_ip_history",
    "get_previous_alerts",
    "get_login_attempts",
    "get_related_connections",
    "get_asset_context",
    "get_attack_mapping",
    "get_playbook",
]
