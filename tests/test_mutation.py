import io
import json
import random
import unittest
from contextlib import redirect_stdout

from defenderforge.cli import main as cli_main
from defenderforge.detections import DetectionConfig, run_all
from defenderforge.mutation import (
    MUTATIONS, SCENARIOS, render_markdown, render_text, run_mutation_suite,
)


def cell(report, scenario, variant):
    return next(r for r in report["results"]
                if r["scenario"] == scenario and r["variant"] == variant)


class TestMutationSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_mutation_suite(seed=42)

    def test_determinism_same_seed_identical(self):
        self.assertEqual(run_mutation_suite(seed=42), self.report)

    def test_scores_stable_across_seeds(self):
        other = run_mutation_suite(seed=7)
        self.assertEqual(other["resilience"], self.report["resilience"])
        self.assertEqual(
            [(r["scenario"], r["variant"], r["detected"])
             for r in other["results"]],
            [(r["scenario"], r["variant"], r["detected"])
             for r in self.report["results"]])

    def test_suite_shape(self):
        self.assertEqual(len(SCENARIOS), 4)
        self.assertEqual(len(MUTATIONS), 6)
        self.assertEqual(len(self.report["results"]), 24)
        self.assertTrue(self.report["synthetic"])
        self.assertIn("Synthetic lab measurement", self.report["label"])

    def test_all_baselines_detected(self):
        for b in self.report["baseline"]:
            self.assertTrue(b["detected"], b)
            self.assertEqual(b["detections_fired"], [b["expected_rule"]], b)

    def test_each_scenario_baseline_fires_expected_rule(self):
        for scenario in SCENARIOS:
            fired = {d.rule_id for d in run_all(scenario.build())}
            self.assertIn(scenario.expected_rule, fired, scenario.id)

    def test_slow_down_evades_every_scenario(self):
        for scenario in SCENARIOS:
            self.assertFalse(
                cell(self.report, scenario.id, "slow-down")["detected"],
                scenario.id)

    def test_distributed_sources_evade_per_ip_rules_only(self):
        # Per-IP grouping (brute-force, spray) is defeated; per-account
        # grouping (MFA fatigue) and travel survive.
        self.assertFalse(cell(self.report, "brute-force-burst",
                              "distributed-sources")["detected"])
        self.assertFalse(cell(self.report, "password-spray",
                              "distributed-sources")["detected"])
        self.assertTrue(cell(self.report, "mfa-fatigue",
                             "distributed-sources")["detected"])
        self.assertTrue(cell(self.report, "impossible-travel",
                             "distributed-sources")["detected"])

    def test_ip_rotation_evades_per_ip_rules_only(self):
        self.assertFalse(cell(self.report, "brute-force-burst",
                              "ip-rotation")["detected"])
        self.assertFalse(cell(self.report, "password-spray",
                              "ip-rotation")["detected"])
        self.assertTrue(cell(self.report, "mfa-fatigue",
                             "ip-rotation")["detected"])

    def test_threshold_skimming_evades_every_scenario(self):
        for scenario in SCENARIOS:
            self.assertFalse(
                cell(self.report, scenario.id, "threshold-skimming")["detected"],
                scenario.id)

    def test_username_casing_does_not_evade(self):
        # UPNs are case-insensitive; the engine normalizes identity
        # before grouping, so casing must not split an account.
        for scenario in SCENARIOS:
            self.assertTrue(
                cell(self.report, scenario.id, "username-casing")["detected"],
                scenario.id)

    def test_interleaved_legit_does_not_suppress_detection(self):
        for scenario in SCENARIOS:
            self.assertTrue(
                cell(self.report, scenario.id, "interleaved-legit")["detected"],
                scenario.id)

    def test_resilience_score_math(self):
        res = self.report["resilience"]
        self.assertEqual(res["per_scenario"]["brute-force-burst"]["score"],
                         round(2 / 6, 4))
        self.assertEqual(res["per_scenario"]["mfa-fatigue"]["score"],
                         round(4 / 6, 4))
        self.assertEqual(res["per_detection"]["password-spray"]
                         ["detected_variants"], 2)
        self.assertEqual(res["per_detection"]["impossible-travel"]
                         ["total_variants"], 6)
        self.assertEqual(res["overall_score"], 0.5)
        self.assertEqual(res["detected_variant_cells"], 12)
        self.assertEqual(res["total_variant_cells"], 24)

    def test_score_formula_recomputed_from_results(self):
        results = self.report["results"]
        expected = round(
            sum(1 for r in results if r["detected"]) / len(results), 4)
        self.assertEqual(self.report["resilience"]["overall_score"], expected)
        for scenario in SCENARIOS:
            cells = [r for r in results if r["scenario"] == scenario.id]
            score = self.report["resilience"]["per_scenario"][scenario.id]
            self.assertEqual(score["score"], round(
                sum(1 for r in cells if r["detected"]) / len(cells), 4))

    def test_mutations_do_not_modify_baseline_events(self):
        scenario = SCENARIOS[0]
        events = scenario.build()
        before = [(e.user_principal_name, e.ip_address, e.created_at)
                  for e in events]
        for mutation in MUTATIONS:
            mutation.apply(events, scenario, random.Random(1),
                           DetectionConfig())
        after = [(e.user_principal_name, e.ip_address, e.created_at)
                 for e in events]
        self.assertEqual(before, after)

    def test_variant_metadata_present(self):
        for r in self.report["results"]:
            self.assertTrue(r["description"], r)
            self.assertTrue(r["evasion_intent"], r)
            self.assertIsInstance(r["detections_fired"], list)

    def test_render_text_contains_scores_and_synthetic_label(self):
        text = render_text(self.report)
        self.assertIn("Synthetic lab measurement", text)
        self.assertIn("Overall resilience: 50%", text)
        self.assertIn("brute-force", text)
        self.assertIn("EVADED", text)
        self.assertIn("DETECTED", text)

    def test_render_markdown_contains_table_and_scores(self):
        md = render_markdown(self.report)
        self.assertIn("Synthetic lab measurement", md)
        self.assertIn("| brute-force-burst | slow-down |", md)
        self.assertIn("**Overall resilience: 50%**", md)
        self.assertIn("Not real-world detection efficacy", md)

    def test_cli_mutate_json_parses(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["mutate", "--seed", "42", "--format", "json"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["seed"], 42)
        self.assertEqual(payload["resilience"]["overall_score"], 0.5)
        self.assertEqual(len(payload["results"]), 24)

    def test_cli_mutate_text_and_md(self):
        for fmt, needle in (("text", "Overall resilience"),
                            ("md", "# Detection mutation testing")):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["mutate", "--format", fmt])
            self.assertEqual(rc, 0)
            self.assertIn(needle, buf.getvalue())

    def test_cli_mutate_out_file(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "mutation.md"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["mutate", "--format", "md",
                               "--out", str(out)])
            self.assertEqual(rc, 0)
            self.assertIn("Overall resilience", out.read_text())


if __name__ == "__main__":
    unittest.main()
