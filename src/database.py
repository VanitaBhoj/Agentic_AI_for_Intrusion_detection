
import sqlite3
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_DIR = PROJECT_ROOT / "database"
DB_PATH = DB_DIR / "ids_events.db"


def get_connection():
    DB_DIR.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS detection_events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                prediction TEXT NOT NULL,
                binary_label INTEGER NOT NULL,
                attack_type TEXT,
                confidence REAL NOT NULL,
                risk_score INTEGER NOT NULL,
                severity TEXT NOT NULL
            )
        """)


def save_detection_event(event: dict):
    with get_connection() as connection:
        connection.execute("""
            INSERT INTO detection_events (
                event_id, timestamp, prediction, binary_label,
                attack_type, confidence, risk_score, severity
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event["event_id"],
            event["timestamp"],
            event["prediction"],
            event["binary_label"],
            event["attack_type"],
            event["confidence"],
            event["risk_score"],
            event["severity"],
        ))


def get_recent_events(limit: int = 20):
    limit = max(1, min(int(limit), 100))

    with get_connection() as connection:
        rows = connection.execute("""
            SELECT *
            FROM detection_events
            ORDER BY timestamp DESC
            LIMIT ?
        """, (limit,)).fetchall()

    return [dict(row) for row in rows]


if __name__ == "__main__":
    initialize_database()
    print(f"Database initialized at: {DB_PATH}")


def get_event_statistics():
    with get_connection() as connection:
        totals = connection.execute("""
            SELECT
                COUNT(*) AS total_events,
                SUM(CASE WHEN prediction = 'ATTACK'
                    THEN 1 ELSE 0 END) AS total_attacks,
                SUM(CASE WHEN prediction = 'BENIGN'
                    THEN 1 ELSE 0 END) AS benign_events
            FROM detection_events
        """).fetchone()

        severity_rows = connection.execute("""
            SELECT severity, COUNT(*) AS count
            FROM detection_events
            GROUP BY severity
        """).fetchall()

        attack_rows = connection.execute("""
            SELECT attack_type, COUNT(*) AS count
            FROM detection_events
            WHERE prediction = 'ATTACK'
            GROUP BY attack_type
            ORDER BY count DESC
        """).fetchall()

    return {
        "total_events": totals["total_events"] or 0,
        "total_attacks": totals["total_attacks"] or 0,
        "benign_events": totals["benign_events"] or 0,
        "severity_distribution": {
            row["severity"]: row["count"]
            for row in severity_rows
        },
        "attack_distribution": {
            row["attack_type"]: row["count"]
            for row in attack_rows
        },
    }
