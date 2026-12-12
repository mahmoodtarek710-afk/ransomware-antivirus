# Sentinel Ransomware Dashboard — Integration Update

## Files
- `database.py`: SQLite schema, safe migrations, old API compatibility, Member 2 integration functions.
- `dashboard.py`: updated dashboard with separate Real, Demo, and Legacy data views.
- `requirements.txt`: Python dependencies.
- `test_database.py`: isolated integration test using a temporary database.

## Install
```bash
py -m pip install -r requirements.txt
```

## Run database integration test
```bash
py test_database.py
```

## Run dashboard
```bash
py -m streamlit run dashboard.py
```

## Member 2 event integration
```python
from database import insert_event

insert_event({
    "time": "2026-12-12 12:00:00",
    "event_type": "file_modified",
    "file_path": "C:/Example/document.txt",
    "old_path": None,
    "process_name": None,
    "cpu_percent": 14.2
})
```

The event dictionary accepts `time` or `timestamp`. `process_name`, `old_path`,
and `cpu_percent` may be `None`.

## Member 2 detection-result integration
```python
from database import insert_detection_result

insert_detection_result({
    "total_events": 15,
    "triggered_rules": ["mass_modification", "high_write_rate"],
    "total_score": 85,
    "risk_level": "High",
    "reasons": ["Unusual file modification rate"]
})
```

`triggered_rules` and `reasons` are stored using `str()` as requested.

## Migration and data separation
The app creates missing tables and uses `ALTER TABLE` to add missing columns.
Existing records are preserved and tagged `legacy`; new API/manual records are
tagged `real`; sample records are tagged `demo`. Overview KPI statistics count
only `real` records. Demo and legacy records can be inspected separately.

## Important
The dashboard does not itself detect ransomware. It displays records supplied
by monitoring/detection components or manually entered through the UI.
