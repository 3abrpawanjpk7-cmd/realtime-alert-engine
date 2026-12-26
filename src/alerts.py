import json
from dataclasses import asdict
from pathlib import Path
from .detector import Alert

def emit_alert(alert: Alert, log_path: str = "alerts.jsonl") -> None:
    payload = json.dumps(asdict(alert))
    print(f"[ALERT] {payload}")
    with Path(log_path).open("a", encoding="utf-8") as f:
        f.write(payload + "\n")