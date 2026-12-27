"""Audit-upgrade regression tests (2026-12-27 master-prompt audit).

Covers: legacy-auth aggregation (8 rules -> 8 demo events, no duplicate
rows), distributed brute-force/spray aggregation (mutation finding),
success-after-failures dedup, config validation, parser hardening, and
Detection-as-Code threshold equivalence at boundaries.
"""
import unittest
from datetime import datetime, timedelta, timezone

from defenderforge.compiler import generate_kql, generate_sigma, load_specs, default_paths
from defenderforge.detections import DetectionConfig, run_all
from defenderforge.demo import generate_events
from defenderforge.models import SignInEvent
from defenderforge.parser import parse_event

BASE = datetime(2026, 1, 15, 9, 0, tzinfo=timezone.utc)


def ev(minutes, user="alice@contoso.example", ip="192.0.2.10", error=0, client="Browser"):
    return SignInEvent(created_at=BASE + timedelta(minutes=minutes),
                       user_principal_name=user, ip_address=ip,
                       error_code=error, client_app=client)


def by_rule(events, rule):
    return [d for d in run_all(events) if d.rule_id == rule]


class TestLegacyAggregation(unittest.TestCase):
    def test_success_and_failure_one_event(self):
        events = [ev(0, client="IMAP"), ev(10, client="POP3", error=50126)]
        found = by_rule(events, "legacy-auth")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "medium")
        self.assertEqual(found[0].evidence["attempts"], 2)
        self.assertEqual(found[0].evidence["client_apps"], ["IMAP", "POP3"])

    def test_all_failures_low_and_window_split(self):
        events = [ev(0, client="IMAP", error=50126), ev(120, client="IMAP", error=50126)]
        found = by_rule(events, "legacy-auth")
        self.assertEqual(len(found), 2)
        self.assertTrue(all(d.severity == "low" for d in found))

    def test_demo_eight_rules_eight_events(self):
        found = run_all(generate_events())
        self.assertEqual(len(found), 8)
        self.assertEqual(len({d.rule_id for d in found}), 8)


class TestDistributedAggregation(unittest.TestCase):
    def test_brute_force_ip_rotation(self):
        events = [ev(i, ip=f"198.51.100.{10 + i}", error=50126) for i in range(9)]
        found = by_rule(events, "brute-force")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence["aggregation"], "distributed")

    def test_brute_force_single_ip_not_double_alerted(self):
        events = [ev(i, ip="198.51.100.60", error=50126) for i in range(9)]
        self.assertEqual(len(by_rule(events, "brute-force")), 1)

    def test_distributed_spray(self):
        events = []
        for n in range(10):
            for r in range(2):
                events.append(ev(n * 2 + r, user=f"user{n}@contoso.example",
                                 ip=f"203.0.113.{10 + n * 2 + r}", error=50126))
        found = by_rule(events, "password-spray")
        self.assertTrue(any(d.evidence.get("aggregation") == "distributed" for d in found))

    def test_distributed_spray_below_bar_no_alert(self):
        # 6 distinct users across many IPs: below distributed bar (8).
        events = [ev(i, user=f"user{i}@contoso.example",
                     ip=f"203.0.113.{10 + i}", error=50126) for i in range(6)]
        self.assertEqual(by_rule(events, "password-spray"), [])


class TestSuccessAfterFailuresDedup(unittest.TestCase):
    def test_consecutive_successes_one_finding(self):
        events = [ev(i, error=50126) for i in range(6)] + [ev(10), ev(12), ev(14)]
        self.assertEqual(len(by_rule(events, "success-after-failures")), 1)

    def test_new_failures_retrigger(self):
        events = ([ev(i, error=50126) for i in range(6)] + [ev(10)]
                  + [ev(40 + i, error=50126) for i in range(6)] + [ev(50)])
        self.assertEqual(len(by_rule(events, "success-after-failures")), 2)


class TestValidationHardening(unittest.TestCase):
    def test_config_rejects_non_positive(self):
        with self.assertRaises(ValueError):
            DetectionConfig(brute_force_count=0)
        with self.assertRaises(ValueError):
            DetectionConfig(mfa_fatigue_window_minutes=-5)

    def test_parser_rejects_out_of_range_coords_and_bool_code(self):
        e = parse_event({"location": {"geoCoordinates": {"latitude": 999, "longitude": -999}},
                         "status": {"errorCode": True}})
        self.assertIsNone(e.latitude)
        self.assertIsNone(e.longitude)
        self.assertIsNone(e.error_code)
        self.assertFalse(e.is_success)


class TestCompilerEquivalenceBoundaries(unittest.TestCase):
    def test_spec_thresholds_match_python_config_defaults(self):
        cfg = DetectionConfig()
        for spec in load_specs(default_paths()["specs_dir"]):
            for key, cfg_key in spec["aggregation"].get("config_keys", {}).items():
                value = spec["aggregation"]
                for part in key.split("."):
                    value = value[part]
                self.assertEqual(value, getattr(cfg, cfg_key),
                                 f"{spec['id']}.{key} drifted from DetectionConfig.{cfg_key}")

    def test_generated_artifacts_carry_threshold_and_window(self):
        for spec in load_specs(default_paths()["specs_dir"]):
            agg = spec["aggregation"]
            if agg.get("window_minutes"):
                self.assertIn(str(int(agg["window_minutes"])), generate_kql(spec), spec["id"])
            self.assertIn(spec["mitre"]["technique_id"].lower(),
                          generate_sigma(spec).lower(), spec["id"])


if __name__ == "__main__":
    unittest.main()
