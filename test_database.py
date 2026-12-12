"""
Run with:
    py test_database.py

This test uses a temporary database and does not modify your project's
ransomware.db file.
"""
import os
import tempfile
from pathlib import Path

temp_dir = tempfile.TemporaryDirectory()
os.environ["RANSOMWARE_DB_PATH"] = str(Path(temp_dir.name) / "integration_test.db")

import database

database.create_database()

event = {
    "time": "2026-12-12 12:00:00",
    "event_type": "file_renamed",
    "file_path": "C:/Test/file.locked",
    "old_path": "C:/Test/file.txt",
    "process_name": None,
    "cpu_percent": 17.5
}
database.insert_event(event)

result = {
    "total_events": 12,
    "triggered_rules": ["mass_modification", "high_write_rate"],
    "total_score": 87.5,
    "risk_level": "Critical",
    "reasons": ["Many files modified quickly", "Unknown process"]
}
database.insert_detection_result(result)

events = database.get_event_records("real")
alerts = database.get_detection_results("real")

assert len(events) == 1, events
assert events[0]["event_type"] == "file_renamed"
assert events[0]["old_path"] == "C:/Test/file.txt"
assert events[0]["process_name"] is None
assert events[0]["cpu_percent"] == 17.5

assert len(alerts) == 1, alerts
assert alerts[0]["total_events"] == 12
assert alerts[0]["risk_level"] == "Critical"
assert alerts[0]["triggered_rules"] == str(result["triggered_rules"])
assert alerts[0]["reasons"] == str(result["reasons"])

stats = database.get_statistics("real")
assert stats["total_events"] == 1
assert stats["total_alerts"] == 1
assert stats["high_risk_alerts"] == 1

print("PASS: Event Dictionary stored and retrieved.")
print("PASS: Detection Result stored and retrieved.")
print("PASS: NULL process_name and cpu_percent handled.")
print("PASS: triggered_rules and reasons stored as str().")
print("PASS: Real-only statistics calculated correctly.")
print("All integration database tests passed.")

temp_dir.cleanup()
