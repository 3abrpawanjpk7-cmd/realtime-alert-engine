import time
from .alerts import emit_alert
from .detector import DetectionEngine
from .events import Event

def run_sim() -> None:
    engine = DetectionEngine(threshold=3, window_sec=60.0, cooldown_sec=30.0)
    base = time.time()
    stream = [
        Event(base + 1, "auth", "10.0.0.5", "AUTH_FAILED"),
        Event(base + 2, "auth", "10.0.0.5", "AUTH_FAILED"),
        Event(base + 3, "auth", "10.0.0.5", "AUTH_FAILED"),
        Event(base + 4, "auth", "10.0.0.5", "AUTH_FAILED"),
        Event(base + 40, "auth", "10.0.0.5", "AUTH_FAILED"),
    ]
    for ev in stream:
        alert = engine.process(ev)
        if alert:
            emit_alert(alert)

if __name__ == "__main__":
    run_sim()