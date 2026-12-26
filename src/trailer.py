import json
import time
from pathlib import Path
from .alerts import emit_alert
from .detector import DetectionEngine
from .events import Event

def parse_event(line: str) -> Event | None:
    line = line.strip()
    if not line:
        return None
    data = json.loads(line)
    return Event(
        timestamp=float(data["timestamp"]),
        source=str(data.get("source", "log")),
        ip=str(data["ip"]),
        event_type=str(data["event_type"]),
        severity=str(data.get("severity", "LOW")),
    )

def tail_file(
    log_path: str,
    engine: DetectionEngine,
    alerts_path: str = "alerts.jsonl",
    poll_interval: float = 0.5,
    from_start: bool = True,
) -> None:
    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(exist_ok=True)

    offset = 0 if from_start else path.stat().st_size

    while True:
        size = path.stat().st_size
        if size < offset:
            offset = 0 # file was truncated or rotated

        with path.open("r", encoding="utf-8") as f:
            f.seek(offset)
            for line in f:
                event = parse_event(line)
                if event is not None:
                    alert = engine.process(event)
                    if alert is not None:
                        emit_alert(alert, log_path=alerts_path)
            offset = f.tell()

        time.sleep(poll_interval)

if __name__ == "__main__":
    engine = DetectionEngine(threshold=3, window_sec=60.0, cooldown_sec=30.0)
    print("Tailing events.jsonl... press Ctrl+C to stop.")
    try:
        tail_file("events.jsonl", engine)
    except KeyboardInterrupt:
        print("\nStopped tailing.")
