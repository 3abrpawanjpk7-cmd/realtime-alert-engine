from collections import defaultdict, deque
from dataclasses import dataclass
from .events import Event

@dataclass
class Alert:
    rule_id: str
    ip: str
    count: int
    severity: str
    timestamp: float

class DetectionEngine:
    def __init__(self, threshold: int = 5, window_sec: float = 60.0, cooldown_sec: float = 120.0):
        self.threshold = threshold
        self.window_sec = window_sec
        self.cooldown_sec = cooldown_sec
        self.failures: dict[str, deque[float]] = defaultdict(deque)
        self.last_alert: dict[tuple[str, str], float] = {}

    def process(self, event: Event) -> Alert | None:
        if event.event_type != "AUTH_FAILED":
            return None

        q = self.failures[event.ip]
        q.append(event.timestamp)
        cutoff = event.timestamp - self.window_sec
        while q and q[0] < cutoff:
            q.popleft()

        if len(q) >= self.threshold:
            key = ("BRUTE_FORCE_AUTH", event.ip)
            prev = self.last_alert.get(key)
            if prev is None or (event.timestamp - prev) >= self.cooldown_sec:
                self.last_alert[key] = event.timestamp
                return Alert("BRUTE_FORCE_AUTH", event.ip, len(q), "HIGH", event.timestamp)
        return None