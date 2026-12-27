import ipaddress
import unittest
from collections import Counter

from defenderforge.db import DefenderDB
from defenderforge.demo import generate_events, generate_raw, seed_demo
from defenderforge.detections import RULE_IDS, run_all

RFC5737 = [ipaddress.ip_network(n) for n in
           ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


class TestDemo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = generate_events()
        cls.detections = run_all(cls.events)
        cls.counts = Counter(d.rule_id for d in cls.detections)

    def test_triggers_all_eight_rules(self):
        for rule_id in RULE_IDS:
            self.assertGreaterEqual(self.counts[rule_id], 1, rule_id)

    def test_all_users_synthetic_domain(self):
        for e in self.events:
            self.assertTrue(e.user.endswith("@contoso.example"), e.user)

    def test_all_ips_rfc5737_documentation_ranges(self):
        for e in self.events:
            ip = ipaddress.ip_address(e.ip_address)
            self.assertTrue(any(ip in net for net in RFC5737), e.ip_address)

    def test_raw_shape_matches_entra_export(self):
        raw = generate_raw()
        self.assertEqual(len(raw), len(self.events))
        for rec in raw:
            self.assertIn("createdDateTime", rec)
            self.assertIn("status", rec)
            self.assertTrue(rec["id"].startswith("synthetic-"))

    def test_normal_users_have_no_detections(self):
        flagged = {d.user for d in self.detections}
        self.assertNotIn("alice@contoso.example", flagged)
        self.assertNotIn("bob@contoso.example", flagged)

    def test_seed_demo_populates_db(self):
        db = DefenderDB(":memory:")
        events, detections = seed_demo(db)
        self.assertEqual(db.stats()["total_events"], len(events))
        self.assertEqual(db.stats()["total_detections"], len(detections))
        db.close()


if __name__ == "__main__":
    unittest.main()
