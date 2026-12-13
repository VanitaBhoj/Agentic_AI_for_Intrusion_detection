from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

from src.config import CORRELATION_WINDOW_SECONDS, DATABASE_DIR, DB_PATH, MAX_STORED_EVENTS
from src.event_confidence import latest_classifier_confidence

_SCHEMA_VERSION = 1

_CURRENT_TABLES = (
    """
    CREATE TABLE IF NOT EXISTS detection_events (
        event_id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        source_ip TEXT,
        dest_ip TEXT,
        dest_port INTEGER,
        protocol TEXT,
        asset_id TEXT,
        prediction TEXT NOT NULL,
        binary_label INTEGER NOT NULL,
        attack_type TEXT,
        confidence REAL NOT NULL,
        anomaly_score REAL NOT NULL DEFAULT 0,
        risk_score INTEGER NOT NULL,
        severity TEXT NOT NULL,
        rule_hits TEXT,
        evidence TEXT,
        incident_id TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS incidents (
        incident_id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        source_ip TEXT,
        dest_ip TEXT,
        status TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        severity TEXT NOT NULL,
        attack_type TEXT,
        event_count INTEGER NOT NULL DEFAULT 1
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS agent_runs (
        run_id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        investigation TEXT,
        analysis TEXT,
        recommendation TEXT,
        FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS response_actions (
        action_id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        playbook_id TEXT,
        actions TEXT NOT NULL,
        status TEXT NOT NULL,
        decided_by TEXT,
        decided_at TEXT,
        FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        entity_type TEXT,
        entity_id TEXT,
        details TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ip_activity (
        source_ip TEXT PRIMARY KEY,
        dest_ip TEXT,
        event_count INTEGER NOT NULL DEFAULT 0,
        attack_count INTEGER NOT NULL DEFAULT 0,
        last_seen TEXT NOT NULL,
        last_prediction TEXT,
        last_attack_type TEXT,
        last_risk INTEGER
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS login_attempts (
        attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        source_ip TEXT,
        dest_ip TEXT,
        dest_port INTEGER,
        service TEXT,
        username TEXT,
        success INTEGER NOT NULL DEFAULT 0,
        event_id TEXT
    )
    """,
)

_COLUMN_CONTRACTS = {
    "detection_events": {
        "event_id": ("TEXT", False, 1, None),
        "timestamp": ("TEXT", True, 0, None),
        "source_ip": ("TEXT", False, 0, None),
        "dest_ip": ("TEXT", False, 0, None),
        "dest_port": ("INTEGER", False, 0, None),
        "protocol": ("TEXT", False, 0, None),
        "asset_id": ("TEXT", False, 0, None),
        "prediction": ("TEXT", True, 0, None),
        "binary_label": ("INTEGER", True, 0, None),
        "attack_type": ("TEXT", False, 0, None),
        "confidence": ("REAL", True, 0, None),
        "anomaly_score": ("REAL", True, 0, "0"),
        "risk_score": ("INTEGER", True, 0, None),
        "severity": ("TEXT", True, 0, None),
        "rule_hits": ("TEXT", False, 0, None),
        "evidence": ("TEXT", False, 0, None),
        "incident_id": ("TEXT", False, 0, None),
    },
    "incidents": {
        "incident_id": ("TEXT", False, 1, None),
        "created_at": ("TEXT", True, 0, None),
        "updated_at": ("TEXT", True, 0, None),
        "source_ip": ("TEXT", False, 0, None),
        "dest_ip": ("TEXT", False, 0, None),
        "status": ("TEXT", True, 0, None),
        "risk_score": ("INTEGER", True, 0, None),
        "severity": ("TEXT", True, 0, None),
        "attack_type": ("TEXT", False, 0, None),
        "event_count": ("INTEGER", True, 0, "1"),
    },
    "agent_runs": {
        "run_id": ("TEXT", False, 1, None),
        "incident_id": ("TEXT", True, 0, None),
        "created_at": ("TEXT", True, 0, None),
        "investigation": ("TEXT", False, 0, None),
        "analysis": ("TEXT", False, 0, None),
        "recommendation": ("TEXT", False, 0, None),
    },
    "response_actions": {
        "action_id": ("TEXT", False, 1, None),
        "incident_id": ("TEXT", True, 0, None),
        "created_at": ("TEXT", True, 0, None),
        "playbook_id": ("TEXT", False, 0, None),
        "actions": ("TEXT", True, 0, None),
        "status": ("TEXT", True, 0, None),
        "decided_by": ("TEXT", False, 0, None),
        "decided_at": ("TEXT", False, 0, None),
    },
    "audit_log": {
        "audit_id": ("INTEGER", False, 1, None),
        "timestamp": ("TEXT", True, 0, None),
        "actor": ("TEXT", True, 0, None),
        "action": ("TEXT", True, 0, None),
        "entity_type": ("TEXT", False, 0, None),
        "entity_id": ("TEXT", False, 0, None),
        "details": ("TEXT", False, 0, None),
    },
    "ip_activity": {
        "source_ip": ("TEXT", False, 1, None),
        "dest_ip": ("TEXT", False, 0, None),
        "event_count": ("INTEGER", True, 0, "0"),
        "attack_count": ("INTEGER", True, 0, "0"),
        "last_seen": ("TEXT", True, 0, None),
        "last_prediction": ("TEXT", False, 0, None),
        "last_attack_type": ("TEXT", False, 0, None),
        "last_risk": ("INTEGER", False, 0, None),
    },
    "login_attempts": {
        "attempt_id": ("INTEGER", False, 1, None),
        "timestamp": ("TEXT", True, 0, None),
        "source_ip": ("TEXT", False, 0, None),
        "dest_ip": ("TEXT", False, 0, None),
        "dest_port": ("INTEGER", False, 0, None),
        "service": ("TEXT", False, 0, None),
        "username": ("TEXT", False, 0, None),
        "success": ("INTEGER", True, 0, "0"),
        "event_id": ("TEXT", False, 0, None),
    },
}
_REQUIRED_COLUMNS = {
    table: set(columns)
    for table, columns in _COLUMN_CONTRACTS.items()
}

_LEGACY_DETECTION_COLUMNS = {
    "event_id", "timestamp", "prediction", "binary_label", "attack_type",
    "confidence", "risk_score", "severity",
}

_DETECTION_EVENT_ADDITIONS = (
    ("source_ip", "TEXT"),
    ("dest_ip", "TEXT"),
    ("dest_port", "INTEGER"),
    ("protocol", "TEXT"),
    ("asset_id", "TEXT"),
    ("anomaly_score", "REAL NOT NULL DEFAULT 0"),
    ("rule_hits", "TEXT"),
    ("evidence", "TEXT"),
    ("incident_id", "TEXT"),
)

_INDEXES = {
    "idx_events_time": ("detection_events", "timestamp"),
    "idx_events_src": ("detection_events", "source_ip"),
    "idx_ip_last_seen": ("ip_activity", "last_seen"),
    "idx_login_src": ("login_attempts", "source_ip"),
}

_REQUIRED_FOREIGN_KEYS = {
    "agent_runs": (
        (0, 0, "incidents", "incident_id", "incident_id", "NO ACTION", "NO ACTION", "NONE"),
    ),
    "response_actions": (
        (0, 0, "incidents", "incident_id", "incident_id", "NO ACTION", "NO ACTION", "NONE"),
    ),
}


def get_connection():
    DATABASE_DIR.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=60, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _table_names(connection: sqlite3.Connection) -> set[str]:
    return {
        row["name"]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )
    }


def _table_columns(connection: sqlite3.Connection, table: str) -> set[str]:
    return {
        row["name"]
        for row in connection.execute(f'PRAGMA table_info("{table}")')
    }


def _create_current_tables(connection: sqlite3.Connection) -> None:
    for statement in _CURRENT_TABLES:
        connection.execute(statement)


def _validate_indexes(connection: sqlite3.Connection) -> None:
    for name, (table, column) in _INDEXES.items():
        existing = next(
            (
                row
                for row in connection.execute(f'PRAGMA index_list("{table}")')
                if row["name"] == name
            ),
            None,
        )
        if existing is None:
            raise sqlite3.DatabaseError(
                f"Current schema is missing index {name}; refusing to initialize."
            )
        key_columns = [
            (row["name"], row["desc"], row["coll"])
            for row in connection.execute(f'PRAGMA index_xinfo("{name}")')
            if row["key"]
        ]
        if (
            existing["unique"] != 0
            or existing["partial"] != 0
            or existing["origin"] != "c"
            or key_columns != [(column, 0, "BINARY")]
        ):
            raise sqlite3.DatabaseError(
                f"Unsupported index definition for {name}; refusing to modify it."
            )


def _ensure_indexes(connection: sqlite3.Connection) -> None:
    for name, (table, column) in _INDEXES.items():
        connection.execute(f"CREATE INDEX IF NOT EXISTS {name} ON {table}({column})")
    _validate_indexes(connection)


def _validate_current_schema(connection: sqlite3.Connection) -> None:
    tables = _table_names(connection)
    for table, contract in _COLUMN_CONTRACTS.items():
        if table not in tables:
            raise sqlite3.DatabaseError(
                f"Current schema is missing table {table}; refusing to initialize."
            )
        column_info = {
            row["name"]: row
            for row in connection.execute(f'PRAGMA table_info("{table}")')
        }
        missing = set(contract) - set(column_info)
        if missing:
            raise sqlite3.DatabaseError(
                f"Unsupported {table} schema; missing columns: {', '.join(sorted(missing))}."
            )
        for column, (expected_type, expected_not_null, expected_pk, expected_default) in contract.items():
            info = column_info[column]
            actual = (
                (info["type"] or "").strip().upper(),
                bool(info["notnull"]),
                info["pk"],
                info["dflt_value"],
            )
            expected = (
                expected_type,
                expected_not_null,
                expected_pk,
                expected_default,
            )
            if actual != expected:
                raise sqlite3.DatabaseError(
                    f"Unsupported {table}.{column} definition; "
                    f"expected {expected}, found {actual}."
                )

    for table, expected in _REQUIRED_FOREIGN_KEYS.items():
        foreign_keys = tuple(sorted(
            (
                row["id"],
                row["seq"],
                row["table"],
                row["from"],
                row["to"],
                row["on_update"].upper(),
                row["on_delete"].upper(),
                row["match"].upper(),
            )
            for row in connection.execute(f'PRAGMA foreign_key_list("{table}")')
        ))
        if foreign_keys != expected:
            raise sqlite3.DatabaseError(
                f"Unsupported {table} schema; foreign-key definition does not match."
            )

    try:
        violations = connection.execute("PRAGMA foreign_key_check").fetchone()
    except sqlite3.DatabaseError as exc:
        raise sqlite3.DatabaseError(
            "Current schema contains an invalid foreign-key parent definition."
        ) from exc
    if violations:
        raise sqlite3.DatabaseError(
            "Current schema contains rows that violate foreign-key constraints."
        )


def _migrate_unversioned_schema(connection: sqlite3.Connection) -> None:
    tables = _table_names(connection)
    if "detection_events" in tables:
        existing_columns = _table_columns(connection, "detection_events")
        missing_legacy = _LEGACY_DETECTION_COLUMNS - existing_columns
        if missing_legacy:
            raise sqlite3.DatabaseError(
                "Unsupported detection_events schema; missing required legacy columns: "
                f"{', '.join(sorted(missing_legacy))}."
            )
        for column, declaration in _DETECTION_EVENT_ADDITIONS:
            if column not in existing_columns:
                connection.execute(
                    f"ALTER TABLE detection_events ADD COLUMN {column} {declaration}"
                )
                existing_columns.add(column)

    _create_current_tables(connection)
    _validate_current_schema(connection)
    _ensure_indexes(connection)


def initialize_database():
    with get_connection() as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version < 0 or version > _SCHEMA_VERSION:
            raise sqlite3.DatabaseError(
                f"Unsupported database schema version {version}; "
                f"this application supports versions 0 through {_SCHEMA_VERSION}."
            )

        if version == _SCHEMA_VERSION:
            _validate_current_schema(connection)
            _validate_indexes(connection)
        else:
            connection.execute("BEGIN IMMEDIATE")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version == _SCHEMA_VERSION:
                _validate_current_schema(connection)
                _validate_indexes(connection)
            elif version != 0:
                raise sqlite3.DatabaseError(
                    f"Unsupported database schema version {version}; "
                    f"this application supports versions 0 through {_SCHEMA_VERSION}."
                )
            else:
                _migrate_unversioned_schema(connection)
                connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
            connection.commit()

        journal_mode_row = connection.execute(
            "PRAGMA journal_mode = WAL"
        ).fetchone()
        journal_mode = journal_mode_row[0] if journal_mode_row else None
        if not isinstance(journal_mode, str) or journal_mode.casefold() != "wal":
            raise sqlite3.DatabaseError(
                "Unable to enable WAL journal mode; "
                f"SQLite returned {journal_mode!r}."
            )


def log_audit(actor: str, action: str, entity_type: str | None, entity_id: str | None, details: dict | None = None):
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO audit_log (timestamp, actor, action, entity_type, entity_id, details)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now(timezone.utc).isoformat(),
                actor,
                action,
                entity_type,
                entity_id,
                json.dumps(details or {}),
            ),
        )


def _find_open_incident(connection: sqlite3.Connection, source_ip: str | None, dest_ip: str | None, now: datetime):
    if not source_ip:
        return None
    window_start = (now - timedelta(seconds=CORRELATION_WINDOW_SECONDS)).isoformat()
    row = connection.execute(
        """
        SELECT * FROM incidents
        WHERE source_ip = ?
          AND status IN ('OPEN', 'INVESTIGATING')
          AND updated_at >= ?
        ORDER BY updated_at DESC
        LIMIT 1
        """,
        (source_ip, window_start),
    ).fetchone()
    return dict(row) if row else None


def save_detection_event(event: dict, write_audit: bool = True, persist_event: bool = True) -> dict:
    now = datetime.now(timezone.utc)
    with get_connection() as connection:
        incident = None
        if event.get("prediction") == "ATTACK" or event.get("risk_score", 0) >= 30:
            incident = _find_open_incident(
                connection, event.get("source_ip"), event.get("dest_ip"), now
            )
            if incident:
                incident_id = incident["incident_id"]
                new_count = int(incident["event_count"]) + 1
                new_risk = max(int(incident["risk_score"]), int(event["risk_score"]))
                severity = event["severity"] if event["risk_score"] >= incident["risk_score"] else incident["severity"]
                attack_type = event.get("attack_type") or incident.get("attack_type")
                connection.execute(
                    """
                    UPDATE incidents
                    SET updated_at = ?, event_count = ?, risk_score = ?, severity = ?, attack_type = ?
                    WHERE incident_id = ?
                    """,
                    (now.isoformat(), new_count, new_risk, severity, attack_type, incident_id),
                )
            else:
                incident_id = event["event_id"]
                connection.execute(
                    """
                    INSERT INTO incidents (
                        incident_id, created_at, updated_at, source_ip, dest_ip,
                        status, risk_score, severity, attack_type, event_count
                    ) VALUES (?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, 1)
                    """,
                    (
                        incident_id,
                        now.isoformat(),
                        now.isoformat(),
                        event.get("source_ip"),
                        event.get("dest_ip"),
                        event["risk_score"],
                        event["severity"],
                        event.get("attack_type"),
                    ),
                )
            event["incident_id"] = incident_id
        else:
            event["incident_id"] = None

        if persist_event:
            connection.execute(
                """
                INSERT INTO detection_events (
                    event_id, timestamp, source_ip, dest_ip, dest_port, protocol, asset_id,
                    prediction, binary_label, attack_type, confidence, anomaly_score,
                    risk_score, severity, rule_hits, evidence, incident_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["event_id"],
                    event["timestamp"],
                    event.get("source_ip"),
                    event.get("dest_ip"),
                    event.get("dest_port"),
                    event.get("protocol"),
                    event.get("asset_id"),
                    event["prediction"],
                    event["binary_label"],
                    event.get("attack_type"),
                    event["confidence"],
                    event.get("anomaly_score", 0.0),
                    event["risk_score"],
                    event["severity"],
                    json.dumps(event.get("rule_hits", [])),
                    json.dumps(event.get("evidence", {})),
                    event.get("incident_id"),
                ),
            )

        _upsert_ip_activity(connection, event)
        _record_auth_telemetry(connection, event)

    if write_audit and event.get("prediction") == "ATTACK":
        log_audit("detection-engine", "alert.created", "event", event["event_id"], {
            "prediction": event["prediction"],
            "risk_score": event["risk_score"],
            "incident_id": event.get("incident_id"),
        })
    return event


AUTH_SERVICE = {21: "ftp", 22: "ssh", 23: "telnet", 3389: "rdp"}


def _record_auth_telemetry(connection: sqlite3.Connection, event: dict):
    port = event.get("dest_port")
    try:
        port = int(port) if port is not None else None
    except (TypeError, ValueError):
        port = None
    if port not in AUTH_SERVICE:
        return
    attack = event.get("prediction") == "ATTACK" or "Brute" in str(event.get("attack_type") or "")
    if attack:
        failed = 8
        usernames = ("root", "admin", "ubuntu")
        rows = [
            (
                event["timestamp"],
                event.get("source_ip"),
                event.get("dest_ip"),
                port,
                AUTH_SERVICE[port],
                usernames[i % 3],
                0,
                event.get("event_id"),
            )
            for i in range(failed)
        ]
    else:
        rows = [
            (
                event["timestamp"],
                event.get("source_ip"),
                event.get("dest_ip"),
                port,
                AUTH_SERVICE[port],
                "user",
                1,
                event.get("event_id"),
            )
        ]
    connection.executemany(
        """
        INSERT INTO login_attempts (
            timestamp, source_ip, dest_ip, dest_port, service, username, success, event_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )


def get_login_attempts(ip: str | None, limit: int = 50) -> list[dict]:
    if not ip:
        return []
    limit = max(1, min(int(limit), 200))
    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT * FROM login_attempts
            WHERE source_ip = ? OR dest_ip = ?
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (ip, ip, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def _upsert_ip_activity(connection: sqlite3.Connection, event: dict):
    source_ip = event.get("source_ip")
    if not source_ip:
        return
    attack_inc = 1 if event.get("prediction") == "ATTACK" else 0
    connection.execute(
        """
        INSERT INTO ip_activity (
            source_ip, dest_ip, event_count, attack_count, last_seen,
            last_prediction, last_attack_type, last_risk
        ) VALUES (?, ?, 1, ?, ?, ?, ?, ?)
        ON CONFLICT(source_ip) DO UPDATE SET
            dest_ip = excluded.dest_ip,
            event_count = ip_activity.event_count + 1,
            attack_count = ip_activity.attack_count + excluded.attack_count,
            last_seen = excluded.last_seen,
            last_prediction = excluded.last_prediction,
            last_attack_type = excluded.last_attack_type,
            last_risk = excluded.last_risk
        """,
        (
            source_ip,
            event.get("dest_ip"),
            attack_inc,
            event["timestamp"],
            event["prediction"],
            event.get("attack_type"),
            event["risk_score"],
        ),
    )


def prune_old_events():
    with get_connection() as connection:
        count = connection.execute("SELECT COUNT(*) AS c FROM detection_events").fetchone()["c"]
        if count <= MAX_STORED_EVENTS:
            return
        extra = count - MAX_STORED_EVENTS
        connection.execute(
            """
            DELETE FROM detection_events
            WHERE event_id IN (
                SELECT event_id FROM detection_events
                WHERE prediction = 'BENIGN'
                ORDER BY timestamp ASC
                LIMIT ?
            )
            """,
            (extra,),
        )


def get_ip_activity(limit: int = 100, attacks_only: bool = False):
    limit = max(1, min(int(limit), 500))
    where = "WHERE attack_count > 0" if attacks_only else ""
    with get_connection() as connection:
        rows = connection.execute(
            f"""
            SELECT * FROM ip_activity
            {where}
            ORDER BY last_seen DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        totals = connection.execute(
            """
            SELECT COUNT(*) AS unique_ips,
                   SUM(CASE WHEN attack_count > 0 THEN 1 ELSE 0 END) AS attacking_ips,
                   SUM(event_count) AS processed_flows
            FROM ip_activity
            """
        ).fetchone()
    return {
        "unique_ips": totals["unique_ips"] or 0,
        "attacking_ips": totals["attacking_ips"] or 0,
        "processed_flows": totals["processed_flows"] or 0,
        "ips": [dict(row) for row in rows],
    }


def incident_has_investigation(incident_id: str) -> bool:
    with get_connection() as connection:
        row = connection.execute(
            "SELECT 1 FROM agent_runs WHERE incident_id = ? LIMIT 1",
            (incident_id,),
        ).fetchone()
    return bool(row)


def get_recent_events(limit: int = 20):
    limit = max(1, min(int(limit), 200))
    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT * FROM detection_events
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [_decode_event(row) for row in rows]


def get_event(event_id: str):
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM detection_events WHERE event_id = ?", (event_id,)
        ).fetchone()
    return _decode_event(row) if row else None


def get_event_statistics():
    with get_connection() as connection:
        totals = connection.execute(
            """
            SELECT
                COUNT(*) AS total_events,
                SUM(CASE WHEN prediction = 'ATTACK' THEN 1 ELSE 0 END) AS total_attacks,
                SUM(CASE WHEN prediction = 'BENIGN' THEN 1 ELSE 0 END) AS benign_events,
                AVG(risk_score) AS avg_risk
            FROM detection_events
            """
        ).fetchone()
        severity_rows = connection.execute(
            "SELECT severity, COUNT(*) AS count FROM detection_events GROUP BY severity"
        ).fetchall()
        attack_rows = connection.execute(
            """
            SELECT attack_type, COUNT(*) AS count
            FROM detection_events
            WHERE prediction = 'ATTACK'
            GROUP BY attack_type
            ORDER BY count DESC
            """
        ).fetchall()
        open_incidents = connection.execute(
            "SELECT COUNT(*) AS count FROM incidents WHERE status IN ('OPEN', 'INVESTIGATING')"
        ).fetchone()["count"]
        ip_totals = connection.execute(
            """
            SELECT COUNT(*) AS unique_ips,
                   SUM(CASE WHEN attack_count > 0 THEN 1 ELSE 0 END) AS attacking_ips,
                   COALESCE(SUM(event_count), 0) AS processed_flows
            FROM ip_activity
            """
        ).fetchone()

    return {
        "total_events": totals["total_events"] or 0,
        "total_attacks": totals["total_attacks"] or 0,
        "benign_events": totals["benign_events"] or 0,
        "avg_risk": round(totals["avg_risk"] or 0, 2),
        "open_incidents": open_incidents or 0,
        "unique_ips": ip_totals["unique_ips"] or 0,
        "attacking_ips": ip_totals["attacking_ips"] or 0,
        "processed_flows": ip_totals["processed_flows"] or 0,
        "severity_distribution": {row["severity"]: row["count"] for row in severity_rows},
        "attack_distribution": {
            row["attack_type"] or "Unknown": row["count"] for row in attack_rows
        },
    }


def get_incidents(limit: int = 50):
    limit = max(1, min(int(limit), 200))
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM incidents ORDER BY updated_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def _normalize_saved_mitre_mapping(
    mapping: object,
    attack_type: str | None,
) -> object:
    if not isinstance(mapping, dict) or not attack_type:
        return mapping
    from src.knowledge_base import get_attack_mapping

    current_mapping = get_attack_mapping(attack_type)
    if (
        not current_mapping.get("tactic_id")
        or mapping.get("technique_id") != current_mapping.get("technique_id")
    ):
        return mapping
    normalized = dict(mapping)
    normalized["tactic_id"] = normalized.get("tactic_id") or current_mapping["tactic_id"]
    normalized["tactic_name"] = normalized.get("tactic_name") or current_mapping["tactic"]
    normalized["technique_name"] = (
        normalized.get("technique_name") or current_mapping["technique"]
    )
    if normalized.get("mapping_status") == "partially_mapped":
        normalized["mapping_status"] = "mapped"
    justification = normalized.get("justification")
    if isinstance(justification, str) and "does not provide a tactic ID" in justification:
        prior_reason = justification.split(
            " The knowledge base does not provide a tactic ID.", 1
        )[0]
        normalized["justification"] = (
            f"{prior_reason} The knowledge base identifies the tactic as "
            f"{current_mapping['tactic_id']}."
        )
    return normalized


def get_incident(incident_id: str):
    with get_connection() as connection:
        incident = connection.execute(
            "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
        ).fetchone()
        if not incident:
            return None
        events = connection.execute(
            """
            SELECT * FROM detection_events
            WHERE incident_id = ?
            ORDER BY timestamp DESC
            """,
            (incident_id,),
        ).fetchall()
        runs = connection.execute(
            """
            SELECT * FROM agent_runs
            WHERE incident_id = ?
            ORDER BY created_at DESC
            """,
            (incident_id,),
        ).fetchall()
        actions = connection.execute(
            """
            SELECT * FROM response_actions
            WHERE incident_id = ?
            ORDER BY created_at DESC
            """,
            (incident_id,),
        ).fetchall()
    incident_data = dict(incident)
    event_data = [_decode_event(row) for row in events]
    agent_runs = [
        _decode_json_fields(
            row, ["investigation", "analysis", "recommendation"]
        )
        for row in runs
    ]
    latest_confidence = latest_classifier_confidence(event_data)
    for agent_run in agent_runs:
        analysis = agent_run.get("analysis")
        if isinstance(analysis, dict):
            if analysis.get("confidence") is None:
                analysis["confidence"] = latest_confidence
            attack_type = analysis.get("attack_type") or incident_data.get("attack_type")
            analysis["mitre_agent"] = _normalize_saved_mitre_mapping(
                analysis.get("mitre_agent"),
                attack_type,
            )
            analysis["mitre"] = _normalize_saved_mitre_mapping(
                analysis.get("mitre"),
                attack_type,
            )
            report = analysis.pop("_incident_report", None)
            if isinstance(report, dict):
                attack_details = report.get("attack_details")
                if (
                    isinstance(attack_details, dict)
                    and attack_details.get("confidence") is None
                ):
                    attack_details["confidence"] = analysis.get("confidence")
                report["mitre_mapping"] = _normalize_saved_mitre_mapping(
                    report.get("mitre_mapping"),
                    attack_type,
                )
                agent_run["report"] = report
    return {
        **incident_data,
        "events": event_data,
        "agent_runs": agent_runs,
        "response_actions": [_decode_json_fields(row, ["actions"]) for row in actions],
    }


def get_ip_history(ip: str, limit: int = 20):
    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT * FROM detection_events
            WHERE source_ip = ? OR dest_ip = ?
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (ip, ip, limit),
        ).fetchall()
    return [_decode_event(row) for row in rows]


def get_previous_alerts(
    ip: str,
    limit: int = 20,
    exclude_event_ids: list[str] | None = None,
):
    exclude_event_ids = [
        event_id
        for event_id in (exclude_event_ids or [])
        if isinstance(event_id, str) and event_id
    ]
    exclusion = ""
    parameters: list = [ip, ip]
    if exclude_event_ids:
        placeholders = ", ".join("?" for _ in exclude_event_ids)
        exclusion = f" AND event_id NOT IN ({placeholders})"
        parameters.extend(exclude_event_ids)
    parameters.append(limit)
    with get_connection() as connection:
        rows = connection.execute(
            f"""
            SELECT * FROM detection_events
            WHERE (source_ip = ? OR dest_ip = ?) AND prediction = 'ATTACK'{exclusion}
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            parameters,
        ).fetchall()
    return [_decode_event(row) for row in rows]


def get_related_connections(source_ip: str, dest_ip: str | None = None, limit: int = 20):
    with get_connection() as connection:
        if dest_ip:
            rows = connection.execute(
                """
                SELECT * FROM detection_events
                WHERE source_ip = ? AND dest_ip = ?
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (source_ip, dest_ip, limit),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT * FROM detection_events
                WHERE source_ip = ?
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (source_ip, limit),
            ).fetchall()
    return [_decode_event(row) for row in rows]


def count_recent_source_events(source_ip: str | None, seconds: int = 300) -> int:
    if not source_ip:
        return 0
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat()
    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT COUNT(*) AS count FROM detection_events
            WHERE source_ip = ? AND timestamp >= ?
            """,
            (source_ip, cutoff),
        ).fetchone()
    return int(row["count"] or 0)


def save_agent_run(run: dict):
    analysis = dict(run["analysis"])
    if isinstance(run.get("report"), dict):
        analysis["_incident_report"] = run["report"]
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO agent_runs (run_id, incident_id, created_at, investigation, analysis, recommendation)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                run["run_id"],
                run["incident_id"],
                run["created_at"],
                json.dumps(run["investigation"]),
                json.dumps(analysis),
                json.dumps(run["recommendation"]),
            ),
        )
        connection.execute(
            "UPDATE incidents SET status = 'INVESTIGATING', updated_at = ? WHERE incident_id = ?",
            (run["created_at"], run["incident_id"]),
        )


def get_incident_audit_log(incident_id: str) -> list[dict]:
    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT * FROM audit_log
            WHERE (entity_type = 'incident' AND entity_id = ?)
               OR (
                    entity_type = 'response_action'
                    AND entity_id IN (
                        SELECT action_id FROM response_actions WHERE incident_id = ?
                    )
               )
            ORDER BY timestamp ASC
            """,
            (incident_id, incident_id),
        ).fetchall()
    return [_decode_json_fields(row, ["details"]) for row in rows]


def save_response_action(action: dict):
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO response_actions (
                action_id, incident_id, created_at, playbook_id, actions, status, decided_by, decided_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                action["action_id"],
                action["incident_id"],
                action["created_at"],
                action.get("playbook_id"),
                json.dumps(action["actions"]),
                action["status"],
                action.get("decided_by"),
                action.get("decided_at"),
            ),
        )


def _update_response_workflow_metadata(
    connection: sqlite3.Connection,
    incident_id: str,
    action_id: str,
    decision: str,
    decided_by: str,
    decided_at: str,
    execution_status: str,
    simulation_result: dict | None,
) -> None:
    rows = connection.execute(
        """
        SELECT run_id, recommendation
        FROM agent_runs
        WHERE incident_id = ?
        ORDER BY created_at DESC
        """,
        (incident_id,),
    ).fetchall()
    for row in rows:
        try:
            recommendation = json.loads(row["recommendation"] or "{}")
        except json.JSONDecodeError:
            continue
        if not isinstance(recommendation, dict):
            continue
        if recommendation.get("response_action_id") != action_id:
            continue
        metadata = recommendation.get("workflow_metadata")
        if not isinstance(metadata, dict):
            metadata = {}
            recommendation["workflow_metadata"] = metadata
        metadata.update(
            {
                "approval_status": decision,
                "decision": decision,
                "decided_by": decided_by,
                "decided_at": decided_at,
                "execution_status": execution_status,
                "simulation_result": simulation_result,
            }
        )
        recommendation["status"] = decision
        recommendation["execution_status"] = execution_status
        recommendation["simulation_result"] = simulation_result
        connection.execute(
            "UPDATE agent_runs SET recommendation = ? WHERE run_id = ?",
            (json.dumps(recommendation), row["run_id"]),
        )
        break


def _simulate_approved_response(
    connection: sqlite3.Connection,
    response_action: sqlite3.Row,
    simulated_at: str,
) -> dict:
    actions = json.loads(response_action["actions"] or "[]")
    if not isinstance(actions, list):
        raise ValueError("Stored response actions must be a list.")
    incident = connection.execute(
        "SELECT source_ip, dest_ip FROM incidents WHERE incident_id = ?",
        (response_action["incident_id"],),
    ).fetchone()
    if incident is None:
        raise ValueError("The incident for this response action no longer exists.")

    return {
        "mode": "SIMULATION_ONLY",
        "simulated_at": simulated_at,
        "target": {
            "source_ip": incident["source_ip"] or "Unavailable",
            "dest_ip": incident["dest_ip"] or "Unavailable",
        },
        "actions": [
            {"description": action, "status": "SIMULATED"}
            for action in actions
            if isinstance(action, str) and action.strip()
        ],
        "message": (
            "Demo simulation only. No firewall, host, or account systems were changed."
        ),
    }


def decide_response(action_id: str, decision: str, decided_by: str) -> dict | None:
    decision = decision.upper()
    if decision not in {"APPROVED", "REJECTED"}:
        raise ValueError("Decision must be APPROVED or REJECTED.")
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM response_actions WHERE action_id = ?", (action_id,)
        ).fetchone()
        if not row:
            return None
        if row["status"] != "PENDING_APPROVAL":
            raise ValueError("This response is no longer pending approval.")
        simulation_result = (
            _simulate_approved_response(connection, row, now)
            if decision == "APPROVED"
            else None
        )
        execution_status = "SIMULATED" if simulation_result else "NOT_EXECUTED"
        connection.execute(
            """
            UPDATE response_actions
            SET status = ?, decided_by = ?, decided_at = ?
            WHERE action_id = ?
            """,
            (decision, decided_by, now, action_id),
        )
        if decision == "REJECTED":
            connection.execute(
                "UPDATE incidents SET status = 'OPEN', updated_at = ? WHERE incident_id = ?",
                (now, row["incident_id"]),
            )
        else:
            connection.execute(
                "UPDATE incidents SET updated_at = ? WHERE incident_id = ?",
                (now, row["incident_id"]),
            )
        _update_response_workflow_metadata(
            connection,
            row["incident_id"],
            action_id,
            decision,
            decided_by,
            now,
            execution_status,
            simulation_result,
        )
    audit_details = {
        "incident_id": row["incident_id"],
        "execution_status": execution_status,
    }
    if simulation_result:
        audit_details["simulation_result"] = simulation_result
    log_audit(
        decided_by,
        f"response.{decision.lower()}",
        "response_action",
        action_id,
        audit_details,
    )
    if simulation_result:
        log_audit(
            decided_by,
            "response.simulated",
            "response_action",
            action_id,
            audit_details,
        )
    return get_incident(row["incident_id"])


def get_audit_log(limit: int = 50):
    limit = max(1, min(int(limit), 200))
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [_decode_json_fields(row, ["details"]) for row in rows]


def _decode_event(row: sqlite3.Row) -> dict:
    event = _decode_json_fields(row, ["rule_hits", "evidence"])
    event["final_detection_label"] = event.get("prediction")
    event["final_detection_binary_label"] = event.get("binary_label")
    evidence = event.get("evidence")
    ml_evidence = evidence.get("ml") if isinstance(evidence, dict) else None
    event["ml_model_label"] = (
        ml_evidence.get("binary_label")
        if isinstance(ml_evidence, dict)
        else None
    )
    return event


def _decode_json_fields(row: sqlite3.Row, fields: list[str]) -> dict:
    item = dict(row)
    for field in fields:
        value = item.get(field)
        if isinstance(value, str) and value:
            try:
                item[field] = json.loads(value)
            except json.JSONDecodeError:
                pass
    return item
