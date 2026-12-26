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

        after_cooldown = engine.process(Event(140, "auth", "10.0.0.5", "AUTH_FAILED"))
        self.assertIsNotNone(after_cooldown)

if __name__ == "__main__":
    unittest.main()