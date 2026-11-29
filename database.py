
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta

DB_PATH = Path(__file__).resolve().parent / "ransomware.db"


def connect_database():
    return sqlite3.connect(DB_PATH)


def create_database():
    with connect_database() as connection:
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                file_path TEXT NOT NULL,
                process_name TEXT NOT NULL
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                description TEXT NOT NULL,
                risk_level TEXT NOT NULL
            )
        """)


def insert_event(event_type, file_path, process_name):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with connect_database() as connection:
        connection.execute("""
            INSERT INTO events
            (timestamp, event_type, file_path, process_name)
            VALUES (?, ?, ?, ?)
        """, (timestamp, event_type, file_path, process_name))


def insert_alert(alert_type, description, risk_level):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with connect_database() as connection:
        connection.execute("""
            INSERT INTO alerts
            (timestamp, alert_type, description, risk_level)
            VALUES (?, ?, ?, ?)
        """, (timestamp, alert_type, description, risk_level))


def get_events():
    with connect_database() as connection:
        return connection.execute("""
            SELECT * FROM events ORDER BY id DESC
        """).fetchall()


def get_alerts():
    with connect_database() as connection:
        return connection.execute("""
            SELECT * FROM alerts ORDER BY id DESC
        """).fetchall()


def get_statistics():
    with connect_database() as connection:
        cursor = connection.cursor()

        cursor.execute("SELECT COUNT(*) FROM events")
        total_events = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM alerts")
        total_alerts = cursor.fetchone()[0]

        cursor.execute("""
            SELECT COUNT(*) FROM alerts
            WHERE risk_level IN ('High', 'Critical')
        """)
        high_risk = cursor.fetchone()[0]

        cursor.execute("""
            SELECT COUNT(*) FROM events
            WHERE timestamp >= ?
        """, ((datetime.now() - timedelta(hours=24)).strftime(
            "%Y-%m-%d %H:%M:%S"),))
        recent_events = cursor.fetchone()[0]

    return total_events, total_alerts, high_risk, recent_events


def load_demo_data():
    """Add demonstration records only if the database is empty."""

    with connect_database() as connection:
        cursor = connection.cursor()

        cursor.execute("SELECT COUNT(*) FROM events")
        event_count = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM alerts")
        alert_count = cursor.fetchone()[0]

        if event_count > 0 or alert_count > 0:
            return False

        now = datetime.now()

        demo_events = [
            ("file_modified", "C:/Users/Admin/Documents/report.docx", "WINWORD.EXE"),
            ("file_created", "C:/Users/Admin/Desktop/new_file.exe", "unknown.exe"),
            ("file_deleted", "C:/Users/Admin/Documents/backup.zip", "powershell.exe"),
            ("suspicious_activity", "C:/Users/Admin/AppData/temp.dat", "unknown.exe"),
            ("file_modified", "C:/Users/Admin/Pictures/photo.jpg", "explorer.exe"),
            ("file_renamed", "C:/Users/Admin/Documents/data.locked", "encryptor.exe"),
            ("file_created", "C:/Users/Admin/AppData/Roaming/temp.exe", "unknown.exe"),
            ("file_modified", "C:/Users/Admin/Desktop/notes.txt", "notepad.exe"),
        ]

        for i, (event_type, file_path, process_name) in enumerate(demo_events):
            timestamp = (now - timedelta(hours=i * 2)).strftime(
                "%Y-%m-%d %H:%M:%S"
            )

            cursor.execute("""
                INSERT INTO events
                (timestamp, event_type, file_path, process_name)
                VALUES (?, ?, ?, ?)
            """, (timestamp, event_type, file_path, process_name))

        demo_alerts = [
            ("Mass File Modification", "Unusual number of files modified in a short period.", "High"),
            ("Suspicious Process", "Unknown process accessed user documents.", "Critical"),
            ("File Encryption Pattern", "Files with unusual extensions were detected.", "Critical"),
            ("Unusual File Deletion", "Multiple files were deleted by one process.", "Medium"),
            ("Suspicious File Creation", "An executable appeared in a temporary folder.", "Low"),
        ]

        for i, (alert_type, description, risk_level) in enumerate(demo_alerts):
            timestamp = (now - timedelta(hours=i * 3)).strftime(
                "%Y-%m-%d %H:%M:%S"
            )

            cursor.execute("""
                INSERT INTO alerts
                (timestamp, alert_type, description, risk_level)
                VALUES (?, ?, ?, ?)
            """, (timestamp, alert_type, description, risk_level))

    return True


# Automatically create the database and tables
create_database()
