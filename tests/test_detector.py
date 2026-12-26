import unittest
from src.detector import DetectionEngine
from src.events import Event


class TestDetectionEngine(unittest.TestCase):
    def test_cooldown_suppresses_duplicate_alerts(self):
        engine = DetectionEngine(threshold=3, window_sec=60.0, cooldown_sec=30.0)
        alerts = [
            engine.process(Event(100 + i, "auth", "10.0.0.5", "AUTH_FAILED"))
            for i in range(1, 5)
        ]
        self.assertEqual(len([a for a in alerts if a is not None]), 1)
        self.assertIsNotNone(engine.process(Event(140, "auth", "10.0.0.5", "AUTH_FAILED")))

    def test_blocklist_alerts_immediately_with_cooldown(self):
        engine = DetectionEngine(blocked_ips={"198.51.100.23"}, cooldown_sec=30.0)
        first = engine.process(Event(200, "auth", "198.51.100.23", "AUTH_OK"))
        second = engine.process(Event(210, "auth", "198.51.100.23", "AUTH_OK"))
        third = engine.process(Event(240, "auth", "198.51.100.23", "AUTH_OK"))
        self.assertIsNotNone(first)
        self.assertEqual(first.rule_id, "BLOCKLIST_HIT")
        self.assertIsNone(second)
        self.assertIsNotNone(third)


if __name__ == "__main__":
    unittest.main()
