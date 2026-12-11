import json
import sqlite3

import pytest

from src import database


@pytest.fixture
def isolated_database(tmp_path, monkeypatch):
    database_path = tmp_path / "ids_events.db"
    monkeypatch.setattr(database, "DATABASE_DIR", tmp_path)
    monkeypatch.setattr(database, "DB_PATH", database_path)
    return database_path


def _connect(path):
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _schema_snapshot(connection):
    tables = [
        row["name"]
        for row in connection.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )
    ]
    records = {
        table: [
            tuple(row)
            for row in connection.execute(f'SELECT * FROM "{table}" ORDER BY 1')
        ]
        for table in tables
    }
    indexes = {
        row["name"]: (
            row["tbl_name"],
            tuple(
                item["name"]
                for item in connection.execute(
                    f'PRAGMA index_info("{row["name"]}")'
                )
            ),
        )
        for row in connection.execute(
            "SELECT name, tbl_name FROM sqlite_master "
            "WHERE type='index' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )
    }
    foreign_keys = {
        table: tuple(
            sorted(
                (row["table"], row["from"], row["to"])
                for row in connection.execute(
                    f'PRAGMA foreign_key_list("{table}")'
                )
            )
        )
        for table in tables
    }
    return records, indexes, foreign_keys


def _insert_current_records(connection, include_detection_event=True):
    connection.execute(
        """
        INSERT INTO incidents (
            incident_id, created_at, updated_at, source_ip, dest_ip, status,
            risk_score, severity, attack_type, event_count
        ) VALUES ('incident-1', 'created', 'updated', '192.0.2.1',
                  '198.51.100.1', 'INVESTIGATING', 72, 'HIGH', 'PortScan', 1)
        """
    )
    if include_detection_event:
        connection.execute(
            """
            INSERT INTO detection_events (
                event_id, timestamp, source_ip, dest_ip, prediction, binary_label,
                attack_type, confidence, anomaly_score, risk_score, severity,
                rule_hits, evidence, incident_id
            ) VALUES (
                'event-1', 'event-time', '192.0.2.1', '198.51.100.1',
                'ATTACK', 1, 'PortScan', 0.9, 0.2, 72, 'HIGH',
                '[]', '{}', 'incident-1'
            )
            """
        )
    connection.execute(
        """
        INSERT INTO agent_runs (
            run_id, incident_id, created_at, investigation, analysis, recommendation
        ) VALUES (
            'run-1', 'incident-1', 'run-time', '{}',
            ?, '{"response_action_id":"action-1","status":"APPROVED"}'
        )
        """,
        (json.dumps({"_incident_report": {"report_id": "report-1"}}),),
    )
    connection.execute(
        """
        INSERT INTO response_actions (
            action_id, incident_id, created_at, playbook_id, actions, status,
            decided_by, decided_at
        ) VALUES (
            'action-1', 'incident-1', 'action-time', 'PB-SCAN-01',
            '["monitor"]', 'APPROVED', 'analyst-1', 'decision-time'
        )
        """
    )
    connection.execute(
        """
        INSERT INTO audit_log (
            audit_id, timestamp, actor, action, entity_type, entity_id, details
        ) VALUES (17, 'audit-time', 'analyst-1', 'response.approved',
                  'response_action', 'action-1', '{"incident_id":"incident-1"}')
        """
    )
    connection.execute(
        """
        INSERT INTO ip_activity (
            source_ip, dest_ip, event_count, attack_count, last_seen,
            last_prediction, last_attack_type, last_risk
        ) VALUES ('192.0.2.1', '198.51.100.1', 1, 1, 'last-seen',
                  'ATTACK', 'PortScan', 72)
        """
    )
    connection.execute(
        """
        INSERT INTO login_attempts (
            attempt_id, timestamp, source_ip, dest_ip, dest_port, service,
            username, success, event_id
        ) VALUES (23, 'login-time', '192.0.2.1', '198.51.100.1', 22,
                  'ssh', 'analyst-test', 0, 'event-1')
        """
    )


def _create_legacy_database(path):
    connection = _connect(path)
    connection.executescript(
        """
        CREATE TABLE detection_events (
            event_id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            prediction TEXT NOT NULL,
            binary_label INTEGER NOT NULL,
            attack_type TEXT,
            confidence REAL NOT NULL,
            risk_score INTEGER NOT NULL,
            severity TEXT NOT NULL
        );
        CREATE TABLE incidents (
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
        );
        CREATE TABLE agent_runs (
            run_id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            investigation TEXT,
            analysis TEXT,
            recommendation TEXT,
            FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
        );
        CREATE TABLE response_actions (
            action_id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            playbook_id TEXT,
            actions TEXT NOT NULL,
            status TEXT NOT NULL,
            decided_by TEXT,
            decided_at TEXT,
            FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
        );
        CREATE TABLE audit_log (
            audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            entity_type TEXT,
            entity_id TEXT,
            details TEXT
        );
        CREATE TABLE ip_activity (
            source_ip TEXT PRIMARY KEY,
            dest_ip TEXT,
            event_count INTEGER NOT NULL DEFAULT 0,
            attack_count INTEGER NOT NULL DEFAULT 0,
            last_seen TEXT NOT NULL,
            last_prediction TEXT,
            last_attack_type TEXT,
            last_risk INTEGER
        );
        CREATE TABLE login_attempts (
            attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT,
            dest_ip TEXT,
            dest_port INTEGER,
            service TEXT,
            username TEXT,
            success INTEGER NOT NULL DEFAULT 0,
            event_id TEXT
        );
        CREATE INDEX idx_events_time ON detection_events(timestamp);
        """
    )
    connection.execute(
        """
        INSERT INTO detection_events (
            event_id, timestamp, prediction, binary_label, attack_type,
            confidence, risk_score, severity
        ) VALUES ('event-1', 'event-time', 'ATTACK', 1, 'PortScan', 0.9, 72, 'HIGH')
        """
    )
    _insert_current_records(connection, include_detection_event=False)
    connection.commit()
    connection.close()


def _create_unversioned_current_schema(path, replacements=None):
    replacements = replacements or {}
    connection = _connect(path)
    for statement in database._CURRENT_TABLES:
        for original, replacement in replacements.items():
            statement = statement.replace(original, replacement)
        connection.execute(statement)
    connection.commit()
    connection.close()


def test_fresh_database_initializes_current_schema_and_repeats_safely(
    isolated_database,
):
    database.initialize_database()
    database.initialize_database()

    connection = _connect(isolated_database)
    try:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
        tables = {
            row["name"]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert {
            "detection_events",
            "incidents",
            "agent_runs",
            "response_actions",
            "audit_log",
            "ip_activity",
            "login_attempts",
        }.issubset(tables)
        assert not any(
            connection.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
            for table in tables
            if table in database._REQUIRED_COLUMNS
        )
        assert len(_schema_snapshot(connection)[1]) == 4
    finally:
        connection.close()


def test_existing_current_schema_records_indexes_and_foreign_keys_are_preserved(
    isolated_database,
):
    database.initialize_database()
    connection = _connect(isolated_database)
    _insert_current_records(connection)
    connection.execute("PRAGMA user_version = 0")
    connection.commit()
    before = _schema_snapshot(connection)
    connection.close()

    database.initialize_database()
    database.initialize_database()

    connection = _connect(isolated_database)
    try:
        after = _schema_snapshot(connection)
        assert after == before
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
    finally:
        connection.close()


def test_legacy_detection_schema_migrates_additively_and_preserves_all_records(
    isolated_database,
):
    _create_legacy_database(isolated_database)
    connection = _connect(isolated_database)
    preserved_tables = (
        "incidents",
        "agent_runs",
        "response_actions",
        "audit_log",
        "ip_activity",
        "login_attempts",
    )
    before = {
        table: [
            tuple(row)
            for row in connection.execute(f'SELECT * FROM "{table}" ORDER BY 1')
        ]
        for table in preserved_tables
    }
    connection.close()

    database.initialize_database()
    database.initialize_database()

    connection = _connect(isolated_database)
    try:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
        event = connection.execute(
            "SELECT * FROM detection_events WHERE event_id='event-1'"
        ).fetchone()
        assert event["event_id"] == "event-1"
        assert event["prediction"] == "ATTACK"
        assert tuple(event)[:8] == (
            "event-1",
            "event-time",
            "ATTACK",
            1,
            "PortScan",
            0.9,
            72,
            "HIGH",
        )
        assert event["source_ip"] is None
        assert event["anomaly_score"] == 0
        assert event["incident_id"] is None
        after = {
            table: [
                tuple(row)
                for row in connection.execute(f'SELECT * FROM "{table}" ORDER BY 1')
            ]
            for table in preserved_tables
        }
        assert after == before

        incident = connection.execute(
            "SELECT incident_id FROM incidents"
        ).fetchone()
        run = connection.execute(
            "SELECT run_id, analysis FROM agent_runs"
        ).fetchone()
        action = connection.execute(
            "SELECT action_id, status, decided_by FROM response_actions"
        ).fetchone()
        audit = connection.execute(
            "SELECT audit_id, action, entity_id FROM audit_log"
        ).fetchone()
        assert incident["incident_id"] == "incident-1"
        assert run["run_id"] == "run-1"
        assert json.loads(run["analysis"])["_incident_report"]["report_id"] == "report-1"
        assert (action["action_id"], action["status"], action["decided_by"]) == (
            "action-1",
            "APPROVED",
            "analyst-1",
        )
        assert (audit["audit_id"], audit["action"], audit["entity_id"]) == (
            17,
            "response.approved",
            "action-1",
        )
        indexes = _schema_snapshot(connection)[1]
        assert indexes["idx_events_time"] == ("detection_events", ("timestamp",))
        assert indexes["idx_events_src"] == ("detection_events", ("source_ip",))
        foreign_keys = _schema_snapshot(connection)[2]
        assert ("incidents", "incident_id", "incident_id") in foreign_keys["agent_runs"]
        assert ("incidents", "incident_id", "incident_id") in foreign_keys["response_actions"]
    finally:
        connection.close()


def test_unsupported_related_schema_rolls_back_partial_migration(isolated_database):
    connection = _connect(isolated_database)
    connection.executescript(
        """
        CREATE TABLE detection_events (
            event_id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            prediction TEXT NOT NULL,
            binary_label INTEGER NOT NULL,
            attack_type TEXT,
            confidence REAL NOT NULL,
            risk_score INTEGER NOT NULL,
            severity TEXT NOT NULL
        );
        CREATE TABLE incidents (incident_id TEXT PRIMARY KEY);
        INSERT INTO detection_events (
            event_id, timestamp, prediction, binary_label, confidence,
            risk_score, severity
        ) VALUES ('event-rollback', 'event-time', 'ATTACK', 1, 0.8, 70, 'HIGH');
        """
    )
    connection.commit()
    connection.close()

    with pytest.raises(sqlite3.DatabaseError, match="Unsupported incidents schema"):
        database.initialize_database()

    connection = _connect(isolated_database)
    try:
        columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(detection_events)")
        }
        assert columns == {
            "event_id",
            "timestamp",
            "prediction",
            "binary_label",
            "attack_type",
            "confidence",
            "risk_score",
            "severity",
        }
        assert connection.execute(
            "SELECT event_id FROM detection_events"
        ).fetchone()["event_id"] == "event-rollback"
        tables = {
            row["name"]
            for row in connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
        }
        assert tables == {"detection_events", "incidents"}
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 0
    finally:
        connection.close()


def test_unknown_legacy_schema_fails_without_dropping_data(isolated_database):
    connection = _connect(isolated_database)
    connection.execute("CREATE TABLE detection_events (event_id TEXT PRIMARY KEY)")
    connection.execute(
        "INSERT INTO detection_events (event_id) VALUES ('preserve-me')"
    )
    connection.commit()
    connection.close()

    with pytest.raises(sqlite3.DatabaseError, match="missing required legacy columns"):
        database.initialize_database()

    connection = _connect(isolated_database)
    try:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 0
        assert connection.execute(
            "SELECT event_id FROM detection_events"
        ).fetchone()["event_id"] == "preserve-me"
        tables = {
            row["name"]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert tables == {"detection_events"}
    finally:
        connection.close()


def test_unknown_future_schema_version_fails_without_modifying_schema(
    isolated_database,
):
    connection = _connect(isolated_database)
    connection.execute("PRAGMA user_version = 99")
    connection.commit()
    connection.close()

    with pytest.raises(sqlite3.DatabaseError, match="Unsupported database schema version"):
        database.initialize_database()

    connection = _connect(isolated_database)
    try:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 99
        assert _schema_snapshot(connection) == ({}, {}, {})
    finally:
        connection.close()


@pytest.mark.parametrize(
    ("original", "replacement", "column"),
    [
        ("confidence REAL NOT NULL", "confidence TEXT NOT NULL", "confidence"),
        ("prediction TEXT NOT NULL", "prediction TEXT", "prediction"),
        ("event_id TEXT PRIMARY KEY", "event_id TEXT", "event_id"),
        (
            "anomaly_score REAL NOT NULL DEFAULT 0",
            "anomaly_score REAL NOT NULL",
            "anomaly_score",
        ),
    ],
)
def test_unversioned_current_schema_with_incompatible_column_contract_is_rejected(
    isolated_database, original, replacement, column
):
    _create_unversioned_current_schema(
        isolated_database, {original: replacement}
    )

    with pytest.raises(sqlite3.DatabaseError, match=rf"detection_events\.{column}"):
        database.initialize_database()

    connection = _connect(isolated_database)
    try:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 0
    finally:
        connection.close()


def test_invalid_foreign_key_parent_definition_is_rejected(isolated_database):
    _create_unversioned_current_schema(
        isolated_database,
        {"incident_id TEXT PRIMARY KEY": "incident_id TEXT"},
    )

    with pytest.raises(sqlite3.DatabaseError, match=r"incidents\.incident_id"):
        database.initialize_database()

    connection = _connect(isolated_database)
    try:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 0
    finally:
        connection.close()


def test_incompatible_foreign_key_actions_are_rejected(isolated_database):
    _create_unversioned_current_schema(
        isolated_database,
        {
            "REFERENCES incidents(incident_id)":
                "REFERENCES incidents(incident_id) ON DELETE CASCADE"
        },
    )

    with pytest.raises(sqlite3.DatabaseError, match="foreign-key definition"):
        database.initialize_database()

    connection = _connect(isolated_database)
    try:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 0
    finally:
        connection.close()


@pytest.mark.parametrize(
    "index_sql",
    [
        "CREATE UNIQUE INDEX idx_events_src ON detection_events(source_ip)",
        (
            "CREATE INDEX idx_events_src ON detection_events(source_ip) "
            "WHERE source_ip IS NOT NULL"
        ),
        "CREATE INDEX idx_events_src ON detection_events(source_ip DESC)",
    ],
)
def test_same_named_incompatible_index_is_rejected_without_replacement(
    isolated_database, index_sql
):
    database.initialize_database()
    connection = _connect(isolated_database)
    connection.execute("DROP INDEX idx_events_src")
    connection.execute(index_sql)
    connection.commit()
    before = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_events_src'"
    ).fetchone()["sql"]
    connection.close()

    with pytest.raises(sqlite3.DatabaseError, match="Unsupported index definition"):
        database.initialize_database()

    connection = _connect(isolated_database)
    try:
        after = connection.execute(
            "SELECT sql FROM sqlite_master "
            "WHERE type='index' AND name='idx_events_src'"
        ).fetchone()["sql"]
        assert after == before
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
    finally:
        connection.close()


def test_rejected_migration_preserves_journal_mode_and_user_version(
    isolated_database,
):
    _create_unversioned_current_schema(
        isolated_database,
        {"incident_id TEXT PRIMARY KEY": "incident_id TEXT"},
    )
    connection = _connect(isolated_database)
    before_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
    before_version = connection.execute("PRAGMA user_version").fetchone()[0]
    connection.close()

    with pytest.raises(sqlite3.DatabaseError):
        database.initialize_database()

    connection = _connect(isolated_database)
    try:
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == before_mode
        assert connection.execute("PRAGMA user_version").fetchone()[0] == before_version
    finally:
        connection.close()


def test_initialization_verifies_wal_activation(isolated_database):
    database.initialize_database()

    connection = _connect(isolated_database)
    try:
        assert connection.execute("PRAGMA journal_mode").fetchone()[0].casefold() == "wal"
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
    finally:
        connection.close()


def test_non_wal_result_fails_after_migration_is_committed(
    isolated_database, monkeypatch
):
    original_get_connection = database.get_connection

    class NonWalResult:
        def fetchone(self):
            return ("delete",)

    class NonWalConnection:
        def __init__(self, connection):
            self.connection = connection

        def __enter__(self):
            self.connection.__enter__()
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return self.connection.__exit__(exc_type, exc_value, traceback)

        def execute(self, statement, *args, **kwargs):
            if " ".join(statement.split()).casefold() == "pragma journal_mode = wal":
                return NonWalResult()
            return self.connection.execute(statement, *args, **kwargs)

        def __getattr__(self, name):
            return getattr(self.connection, name)

    monkeypatch.setattr(
        database,
        "get_connection",
        lambda: NonWalConnection(original_get_connection()),
    )

    with pytest.raises(sqlite3.DatabaseError, match="SQLite returned 'delete'"):
        database.initialize_database()

    connection = _connect(isolated_database)
    try:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
        tables = {
            row["name"]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert {
            "detection_events",
            "incidents",
            "agent_runs",
            "response_actions",
            "audit_log",
            "ip_activity",
            "login_attempts",
        }.issubset(tables)
    finally:
        connection.close()
