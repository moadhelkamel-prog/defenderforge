"""Sentinel cost estimator + MITRE coverage score + dashboard card tests."""
import json
import unittest
from pathlib import Path

from defenderforge.compiler import load_specs
from defenderforge.cost import (
    DAYS_PER_MONTH, estimate_ingestion, estimate_monthly_cost, format_estimate,
)
from defenderforge.coverage import (
    CURATED_KQL_REGISTRY, TOTAL_TACTICS, badge_data, compute_coverage,
    format_coverage, load_coverage, parse_curated_kql,
)
from defenderforge.dashboard import render_html

ROOT = Path(__file__).resolve().parent.parent


class CostMathTests(unittest.TestCase):
    def test_ingestion_known_inputs(self):
        est = estimate_ingestion(events_per_day=500_000, avg_event_kb=2.0)
        self.assertAlmostEqual(est.gb_per_day, 1.0)
        self.assertAlmostEqual(est.gb_per_month, DAYS_PER_MONTH)

    def test_ingestion_scales_with_event_size(self):
        est = estimate_ingestion(events_per_day=50_000, avg_event_kb=2.0)
        self.assertAlmostEqual(est.gb_per_day, 0.1)
        self.assertAlmostEqual(est.gb_per_month, 0.1 * DAYS_PER_MONTH)

    def test_monthly_cost_default_assumptions(self):
        est = estimate_monthly_cost(events_per_day=500_000, avg_event_kb=2.0)
        self.assertAlmostEqual(est.price_per_gb, 2.76 + 2.46)
        self.assertAlmostEqual(est.ingestion_cost_monthly,
                               DAYS_PER_MONTH * 5.22)
        self.assertEqual(est.retention_cost_monthly, 0.0)  # 90 days included
        self.assertAlmostEqual(est.total_monthly, est.ingestion_cost_monthly)

    def test_price_per_gb_override(self):
        est = estimate_monthly_cost(events_per_day=500_000, avg_event_kb=2.0,
                                    price_per_gb=1.0)
        self.assertAlmostEqual(est.total_monthly, DAYS_PER_MONTH * 1.0)

    def test_retention_beyond_90_days_costs_extra(self):
        base = estimate_monthly_cost(events_per_day=500_000, avg_event_kb=2.0,
                                     retention_days=90)
        longer = estimate_monthly_cost(events_per_day=500_000, avg_event_kb=2.0,
                                       retention_days=180)
        # 1 GB/day * 90 extra days * $0.10/GB-month = $9.00/month
        self.assertAlmostEqual(longer.retention_cost_monthly, 9.0)
        self.assertAlmostEqual(longer.total_monthly, base.total_monthly + 9.0)

    def test_zero_events_zero_cost(self):
        est = estimate_monthly_cost(events_per_day=0)
        self.assertEqual(est.gb_per_day, 0.0)
        self.assertEqual(est.total_monthly, 0.0)

    def test_invalid_inputs_rejected(self):
        with self.assertRaises(ValueError):
            estimate_ingestion(events_per_day=-1)
        with self.assertRaises(ValueError):
            estimate_ingestion(events_per_day=10, avg_event_kb=0)
        with self.assertRaises(ValueError):
            estimate_monthly_cost(events_per_day=10, retention_days=-5)
        with self.assertRaises(ValueError):
            estimate_monthly_cost(events_per_day=10, price_per_gb=-1)

    def test_estimate_is_labelled_with_assumptions(self):
        text = format_estimate(estimate_monthly_cost(events_per_day=50_000))
        self.assertIn("ESTIMATE", text)
        self.assertIn("not a quote", text)
        self.assertIn("GB/day", text)
        self.assertIn("GB/month", text)
        self.assertIn("$2.76", text)
        self.assertIn("$2.46", text)


class CoverageMathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.specs = load_specs(ROOT / "detections" / "specs")
        cls.report = load_coverage(ROOT)

    def test_total_is_14_enterprise_tactics(self):
        self.assertEqual(TOTAL_TACTICS, 14)
        self.assertEqual(self.report.total_tactics, 14)
        self.assertEqual(len(self.report.per_tactic), 14)

    def test_coverage_score_from_real_registry(self):
        # Specs cover Initial Access + Credential Access; curated KQL adds
        # Execution, Persistence, Privilege Escalation, Defense Evasion,
        # Collection, Exfiltration -> 8/14.
        self.assertEqual(self.report.covered_tactics, 8)
        self.assertAlmostEqual(self.report.percent, 100.0 * 8 / 14)
        self.assertEqual(self.report.score, "8/14 tactics (57%)")
        self.assertEqual(self.report.spec_detections, 8)
        self.assertEqual(self.report.curated_detections, 12)

    def test_specs_only_cover_three_tactics(self):
        report = compute_coverage(self.specs, curated=[])
        self.assertEqual(report.covered_tactics, 3)
        covered = {e.tactic for e in report.per_tactic if e.detection_count}
        self.assertEqual(covered, {"Initial Access", "Credential Access", "Defense Evasion"})  # T1550 -> TA0005

    def test_per_tactic_counts_and_techniques(self):
        by_id = {e.tactic_id: e for e in self.report.per_tactic}
        cred = by_id["TA0006"]
        self.assertEqual(cred.detection_count, 8)  # 4 specs + 4 curated KQL
        self.assertIn("T1110.003", cred.techniques)
        self.assertIn("T1621", cred.techniques)
        self.assertEqual(by_id["TA0001"].detection_count, 4)  # 3 specs + 1 curated
        self.assertEqual(by_id["TA0002"].techniques, ["T1059"])
        self.assertEqual(by_id["TA0040"].detection_count, 0)  # Impact: no detection

    def test_curated_registry_matches_kql_headers(self):
        parsed = parse_curated_kql(ROOT / "detections")
        self.assertEqual(parsed, CURATED_KQL_REGISTRY)

    def test_badge_data_shields_format(self):
        badge = badge_data(self.report)
        self.assertEqual(badge["label"], "MITRE coverage")
        self.assertEqual(badge["message"], "8/14 tactics (57%)")
        self.assertIn(badge["color"], ("green", "yellowgreen", "yellow", "orange"))
        committed = json.loads((ROOT / "docs" / "coverage.json").read_text())
        self.assertEqual(committed, badge)

    def test_format_coverage_lists_all_tactics(self):
        text = format_coverage(self.report)
        self.assertIn("8/14 tactics (57%)", text)
        self.assertIn("TA0006", text)
        self.assertIn("TA0040", text)


class DashboardCardTests(unittest.TestCase):
    def test_dashboard_contains_cost_and_coverage_cards(self):
        stats = {"total_events": 50_000, "total_detections": 3,
                 "successful_signins": 40_000, "failed_signins": 10_000,
                 "by_severity": {}, "by_tactic": {}, "timeline_by_hour": [],
                 "top_users": [], "top_ips": []}
        body = render_html(stats, [])
        self.assertIn("Sentinel cost ESTIMATE", body)
        self.assertIn("not a quote", body)
        self.assertIn("MITRE ATT&amp;CK tactic coverage", body)
        self.assertIn("8/14 tactics (57%)", body)
        self.assertIn("MITRE coverage by tactic", body)
        self.assertIn("TA0006", body)


if __name__ == "__main__":
    unittest.main()
