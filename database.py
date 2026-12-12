import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

# You can override this path for tests or deployment with RANSOMWARE_DB_PATH.
DB_PATH = Path(
    os.environ.get(
        "RANSOMWARE_DB_PATH",
        str(Path(__file__).resolve().parent / "ransomware.db")
    )
)


@contextmanager
def connect_database():
    """Open a SQLite connection and always close it."""
    connection = sqlite3.connect(DB_PATH, timeout=30)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _columns(connection, table_name):
    return {
        row["name"]
        for row in connection.execute(f"PRAGMA table_info({table_name})").fetchall()
    }


def create_database():
    """
    Create tables if missing, then migrate existing tables in place.
    Existing records are retained and tagged as 'legacy' so they are not
    accidentally counted as real monitoring data.
    """
    with connect_database() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                event_type TEXT,
                file_path TEXT,
                process_name TEXT
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                alert_type TEXT,
                description TEXT,
                risk_level TEXT
            )
        """)

        # Events migration: add only missing columns.
        event_columns = _columns(connection, "events")
        event_migrations = {
            "old_path": "TEXT",
            "cpu_percent": "REAL",
            "source": "TEXT NOT NULL DEFAULT 'legacy'"
        }
        for column, definition in event_migrations.items():
            if column not in event_columns:
                connection.execute(
                    f"ALTER TABLE events ADD COLUMN {column} {definition}"
                )

        # Alerts migration: preserve the original alert columns and add
        # fields returned by Member 2's detection engine.
        alert_columns = _columns(connection, "alerts")
        alert_migrations = {
            "total_events": "INTEGER",
            "triggered_rules": "TEXT",
            "total_score": "REAL",
            "reasons": "TEXT",
            "source": "TEXT NOT NULL DEFAULT 'legacy'"
        }
        for column, definition in alert_migrations.items():
            if column not in alert_columns:
                connection.execute(
                    f"ALTER TABLE alerts ADD COLUMN {column} {definition}"
                )


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def insert_event(event, file_path=None, process_name=None, *, source="real"):
    """
    Preferred integration API:
        insert_event({
            "time": "...", "event_type": "...", "file_path": "...",
            "old_path": "...", "process_name": None, "cpu_percent": 12.5
        })

    Backward-compatible API:
        insert_event(event_type, file_path, process_name)

    The dictionary accepts either 'time' or the older 'timestamp' key.
    """
    if isinstance(event, dict):
        data = event
        timestamp = data.get("time") or data.get("timestamp") or _now()
        event_type = data.get("event_type")
        current_path = data.get("file_path")
        old_path = data.get("old_path")
        process = data.get("process_name")
        cpu_percent = data.get("cpu_percent")
    else:
        # Compatibility with the previous three-argument function.
        timestamp = _now()
        event_type = event
        current_path = file_path
        old_path = None
        process = process_name
        cpu_percent = None

    if not event_type:
        raise ValueError("Event is missing 'event_type'.")
    if not current_path:
        raise ValueError("Event is missing 'file_path'.")

    if cpu_percent in ("", None):
        cpu_value = None
    else:
        try:
            cpu_value = float(cpu_percent)
        except (TypeError, ValueError):
            raise ValueError("'cpu_percent' must be a number or None.")

    with connect_database() as connection:
        connection.execute("""
            INSERT INTO events
            (timestamp, event_type, file_path, old_path,
             process_name, cpu_percent, source)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            str(timestamp), str(event_type), str(current_path),
            old_path, process, cpu_value, source
        ))


def insert_alert(alert_type, description, risk_level):
    """Backward-compatible function for the original manual alert form."""
    with connect_database() as connection:
        connection.execute("""
            INSERT INTO alerts
            (timestamp, alert_type, description, risk_level, source)
            VALUES (?, ?, ?, ?, 'real')
        """, (_now(), alert_type, description, risk_level))


def insert_detection_result(result):
    """
    Store the dictionary returned by Member 2:
    total_events, triggered_rules, total_score, risk_level, reasons.
    triggered_rules and reasons are converted to str() as requested.
    """
    if not isinstance(result, dict):
        raise TypeError("Detection result must be a dictionary.")

    required = ("total_events", "triggered_rules", "total_score",
                "risk_level", "reasons")
    missing = [key for key in required if key not in result]
    if missing:
        raise ValueError(
            "Detection result is missing: " + ", ".join(missing)
        )

    with connect_database() as connection:
        connection.execute("""
            INSERT INTO alerts
            (timestamp, alert_type, description, total_events,
             triggered_rules, total_score, risk_level, reasons, source)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'real')
        """, (
            str(result.get("time") or result.get("timestamp") or _now()),
            result.get("alert_type", "Detection Result"),
            str(result.get("description", "")),
            int(result["total_events"]),
            str(result["triggered_rules"]),
            float(result["total_score"]),
            str(result["risk_level"]),
            str(result["reasons"])
        ))


def get_events():
    """Legacy return shape retained: id, timestamp, event_type, file_path, process_name."""
    with connect_database() as connection:
        rows = connection.execute("""
            SELECT id, timestamp, event_type, file_path, process_name
            FROM events ORDER BY id DESC
        """).fetchall()
        return [tuple(row) for row in rows]


def get_event_records(source=None):
    """Return all six Member 2 event fields plus id and source."""
    query = """
        SELECT id, timestamp, event_type, file_path, old_path,
               process_name, cpu_percent, source
        FROM events
    """
    params = ()
    if source:
        query += " WHERE source = ?"
        params = (source,)
    query += " ORDER BY id DESC"

    with connect_database() as connection:
        rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]


def get_alerts():
    """Legacy return shape retained for older code."""
    with connect_database() as connection:
        rows = connection.execute("""
            SELECT id, timestamp, alert_type, description, risk_level
            FROM alerts ORDER BY id DESC
        """).fetchall()
        return [tuple(row) for row in rows]


def get_detection_results(source=None):
    """Return original alert fields and all Member 2 detection-result fields."""
    query = """
        SELECT id, timestamp, alert_type, description, total_events,
               triggered_rules, total_score, risk_level, reasons, source
        FROM alerts
    """
    params = ()
    if source:
        query += " WHERE source = ?"
        params = (source,)
    query += " ORDER BY id DESC"

    with connect_database() as connection:
        rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]


def get_statistics(source="real"):
    """Dashboard statistics are real-only by default."""
    with connect_database() as connection:
        event_count = connection.execute(
            "SELECT COUNT(*) FROM events WHERE source = ?", (source,)
        ).fetchone()[0]

        alert_count = connection.execute(
            "SELECT COUNT(*) FROM alerts WHERE source = ?", (source,)
        ).fetchone()[0]

        high_risk = connection.execute("""
            SELECT COUNT(*) FROM alerts
            WHERE source = ? AND lower(risk_level) IN ('high', 'critical')
        """, (source,)).fetchone()[0]

        cutoff = (datetime.now() - timedelta(hours=24)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        recent_events = connection.execute("""
            SELECT COUNT(*) FROM events
            WHERE source = ? AND timestamp >= ?
        """, (source, cutoff)).fetchone()[0]

    return {
        "total_events": event_count,
        "total_alerts": alert_count,
        "high_risk_alerts": high_risk,
        "events_last_24h": recent_events
    }


# Keep these earlier helper functions available for older dashboard code.
def count_events():
    return get_statistics("real")["total_events"]


def count_alerts():
    return get_statistics("real")["total_alerts"]


def count_high_risk():
    return get_statistics("real")["high_risk_alerts"]


def load_demo_data():
    """Insert clearly tagged demo records; never label them as real."""
    with connect_database() as connection:
        demo_count = connection.execute("""
            SELECT
                (SELECT COUNT(*) FROM events WHERE source = 'demo') +
                (SELECT COUNT(*) FROM alerts WHERE source = 'demo')
        """).fetchone()[0]

        if demo_count:
            return False

        now = datetime.now()
        demo_events = [
            ("file_modified", "C:/Demo/report.docx", None, "WINWORD.EXE", 8.2),
            ("file_created", "C:/Demo/new_file.exe", None, "unknown.exe", 14.5),
            ("file_deleted", "C:/Demo/backup.zip", None, None, 4.1),
            ("file_renamed", "C:/Demo/data.locked", "C:/Demo/data.txt", "demo.exe", 21.0),
            ("suspicious_activity", "C:/Demo/temp.dat", None, None, 32.4),
        ]

        for i, row in enumerate(demo_events):
            event_type, path, old_path, process, cpu = row
            timestamp = (now - timedelta(hours=i * 2)).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            connection.execute("""
                INSERT INTO events
                (timestamp, event_type, file_path, old_path,
                 process_name, cpu_percent, source)
                VALUES (?, ?, ?, ?, ?, ?, 'demo')
            """, (timestamp, event_type, path, old_path, process, cpu))

        demo_alerts = [
            (18, ["mass_modification", "high_file_write_rate"], 82, "High",
             ["Unusual number of files modified in a short period."]),
            (7, ["unknown_process"], 94, "Critical",
             ["Unknown process accessed user documents."]),
            (12, ["suspicious_extension"], 91, "Critical",
             ["Files with unusual extensions were detected."]),
            (4, ["rapid_deletion"], 56, "Medium",
             ["Multiple files were deleted by one process."]),
        ]

        for i, (total, rules, score, risk, reasons) in enumerate(demo_alerts):
            timestamp = (now - timedelta(hours=i * 3)).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            connection.execute("""
                INSERT INTO alerts
                (timestamp, alert_type, description, total_events,
                 triggered_rules, total_score, risk_level, reasons, source)
                VALUES (?, 'Demo Detection', 'Illustrative demo result',
                        ?, ?, ?, ?, ?, 'demo')
            """, (timestamp, total, str(rules), float(score), risk, str(reasons)))

    return True


# Safe to call repeatedly: migrations only add columns that are missing.
create_database()
