def test_blocklist_alerts_immediately_with_cooldown(self):
        engine = DetectionEngine(blocked_ips={"198.51.100.23"}, cooldown_sec=30.0)
        first = engine.process(Event(200, "auth", "198.51.100.23", "AUTH_OK"))
        second = engine.process(Event(210, "auth", "198.51.100.23", "AUTH_OK"))
        third = engine.process(Event(240, "auth", "198.51.100.23", "AUTH_OK"))

        self.assertIsNotNone(first)
        self.assertEqual(first.rule_id, "BLOCKLIST_HIT")
        self.assertIsNone(second)
        self.assertIsNotNone(third)