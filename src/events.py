from dataclasses import dataclass

@dataclass
class Event:
    timestamp: float
    source: str
    ip: str
    event_type: str
    severity: str = "LOW"