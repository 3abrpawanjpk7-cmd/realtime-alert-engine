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
    def __init__(
        self,
        threshold: int = 5,
        window_sec: float = 60.0,
        cooldown_sec: float = 120.0,
        blocked_ips: set[str] | None = None,
    ):
        self.threshold = threshold
        self.window_sec = window_sec
        self.cooldown_sec = cooldown_sec
        self.blocked_ips: set[str] = set(blocked_ips) if blocked_ips else set()
        self.failures: dict[str, deque[float]] = defaultdict(deque)
        self.last_alert: dict[tuple[str, str], float] = {}

    def _should_emit(self, rule_id: str, ip: str, timestamp: float) -> bool:
        key = (rule_id, ip)
        prev = self.last_alert.get(key)
        if prev is None or (timestamp - prev) >= self.cooldown_sec:
            self.last_alert[key] = timestamp
            return True
        return False

    def process(self, event: Event) -> Alert | None:
        if event.ip in self.blocked_ips:
            if self._should_emit("BLOCKLIST_HIT", event.ip, event.timestamp):
                return Alert("BLOCKLIST_HIT", event.ip, 1, "CRITICAL", event.timestamp)
            return None

        if event.event_type != "AUTH_FAILED":
            return None

        q = self.failures[event.ip]
        q.append(event.timestamp)
        cutoff = event.timestamp - self.window_sec
        while q and q[0] < cutoff:
            q.popleft()

        if len(q) >= self.threshold:
            if self._should_emit("BRUTE_FORCE_AUTH", event.ip, event.timestamp):
                return Alert("BRUTE_FORCE_AUTH", event.ip, len(q), "HIGH", event.timestamp)
        return None

