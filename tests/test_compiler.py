"""Detection-as-Code compiler tests: specs, golden KQL/Sigma, equivalence, drift."""
import copy
import json
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from defenderforge.compiler import (
    SpecError, check_drift, compile_all, generate_kql, generate_sigma,
    load_compiled_config, load_specs, validate_spec,
)
from defenderforge.detections import DetectionConfig, RULE_IDS, run_all
from defenderforge.models import SignInEvent

ROOT = Path(__file__).resolve().parent.parent
SPECS_DIR = ROOT / "detections" / "specs"
BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def make_event(user="alice@contoso.example", ip="192.0.2.10", error=50126,
               minutes=0, **kw):
    return SignInEvent(user_principal_name=user, ip_address=ip, error_code=error,
                       created_at=BASE + timedelta(minutes=minutes), **kw)


class SpecSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.specs = load_specs(SPECS_DIR)
        cls.by_id = {s["id"]: s for s in cls.specs}

    def test_eight_specs_match_python_rule_ids(self):
        self.assertEqual(len(self.specs), 8)
        self.assertEqual(sorted(self.by_id), sorted(RULE_IDS))

    def test_every_spec_has_required_fields(self):
        for spec in self.specs:
            for key in ("id", "title", "description", "severity", "mitre", "source",
                        "filters", "grouping", "aggregation", "evidence",
                        "false_positives"):
                self.assertIn(key, spec, f"{spec['id']} missing {key}")
            self.assertEqual(spec["source"]["table"], "SigninLogs")
            self.assertEqual(spec["source"]["python_source"], "entra_signins")
            self.assertTrue(spec["evidence"])
            self.assertTrue(spec["false_positives"])

    def test_mitre_format(self):
        for spec in self.specs:
            self.assertRegex(spec["mitre"]["tactic_id"], r"^TA\d{4}$")
            self.assertRegex(spec["mitre"]["technique_id"], r"^T\d{4}(\.\d{3})?$")

    def test_thresholds_match_detection_config_defaults(self):
        cfg = DetectionConfig()
        expected = {
            "impossible-travel": (cfg.impossible_travel_max_speed_kmh, None),
            "mfa-fatigue": (cfg.mfa_fatigue_count, cfg.mfa_fatigue_window_minutes),
            "password-spray": (cfg.password_spray_distinct_users,
                               cfg.password_spray_window_minutes),
            "brute-force": (cfg.brute_force_count, cfg.brute_force_window_minutes),
            "token-replay": (2, cfg.token_replay_window_minutes),
            "success-after-failures": (cfg.success_after_failures_count,
                                       cfg.success_after_failures_window_minutes),
        }
        for rule_id, (threshold, window) in expected.items():
            agg = self.by_id[rule_id]["aggregation"]
            self.assertEqual(agg["threshold"], threshold, rule_id)
            self.assertEqual(agg["window_minutes"], window, rule_id)
        self.assertEqual(
            self.by_id["impossible-travel"]["aggregation"]["extra"]["min_distance_km"],
            cfg.impossible_travel_min_distance_km)
        self.assertEqual(
            self.by_id["password-spray"]["aggregation"]["extra"]["max_per_user"],
            cfg.password_spray_max_per_user)

    def test_validation_rejects_bad_specs(self):
        good = copy.deepcopy(self.by_id["brute-force"])
        for mutate in (
            lambda s: s.pop("severity"),
            lambda s: s.update(severity="urgent"),
            lambda s: s["mitre"].update(technique_id="X1110"),
            lambda s: s["mitre"].update(tactic_id="TA06"),
            lambda s: s["aggregation"].update(type="magic"),
            lambda s: s["aggregation"].update(threshold=0),
            lambda s: s["filters"].append(
                {"field": "ResultType", "operator": "contains", "value": 0}),
            lambda s: s.update(id="Bad ID"),
        ):
            bad = copy.deepcopy(good)
            mutate(bad)
            with self.assertRaises(SpecError):
                validate_spec(bad, source="bad.json")


class KqlGoldenTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.specs = load_specs(SPECS_DIR)

    def test_generated_kql_golden_checks(self):
        for spec in self.specs:
            kql = generate_kql(spec)
            self.assertIn(
                f"GENERATED from detections/specs/{spec['id']}.json — do not edit manually",
                kql)
            self.assertIn("SigninLogs", kql)
            self.assertIn(f"let Threshold = {spec['aggregation']['threshold']}", kql)
            if spec["aggregation"]["window_minutes"] is not None:
                self.assertIn(
                    f"let WindowMinutes = {spec['aggregation']['window_minutes']}", kql)
                self.assertIn("bin(TimeGenerated, Window)", kql)
            self.assertIn(spec["mitre"]["technique_id"], kql)
            self.assertIn(spec["mitre"]["tactic_id"], kql)
            self.assertIn(f'RuleId = "{spec["id"]}"', kql)
            self.assertIn(f'Severity = "{spec["severity"].capitalize()}"', kql)

    def test_kql_filters_translated(self):
        by_id = {s["id"]: s for s in self.specs}
        self.assertIn("| where ResultType in (50074, 50076, 500121)",
                      generate_kql(by_id["mfa-fatigue"]))
        self.assertIn("| where ResultType != 0", generate_kql(by_id["password-spray"]))
        self.assertIn('ClientAppUsed in ("IMAP", "POP3"',
                      generate_kql(by_id["legacy-auth"]))
        self.assertIn('RiskState !in ("remediated", "dismissed")',
                      generate_kql(by_id["risky-signin"]))

    def test_committed_kql_matches_generation(self):
        for spec in self.specs:
            committed = (ROOT / "detections" / "kql" / f"{spec['id']}.kql").read_text()
            self.assertEqual(committed, generate_kql(spec), spec["id"])


class SigmaGoldenTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.specs = load_specs(SPECS_DIR)

    def test_generated_sigma_golden_checks(self):
        for spec in self.specs:
            yml = generate_sigma(spec)
            self.assertIn(
                f"GENERATED from detections/specs/{spec['id']}.json — do not edit manually",
                yml)
            self.assertIn("status: experimental", yml)
            self.assertIn("product: azure", yml)
            self.assertIn("service: signinlogs", yml)
            self.assertIn(f"level: {spec['severity']}", yml)
            self.assertIn(f"attack.{spec['mitre']['technique_id'].lower()}", yml)
            self.assertIn("condition:", yml)
            self.assertRegex(yml, r"(?m)^id: [0-9a-f-]{36}$")
            self.assertIn(json.dumps(spec["title"]), yml)

    def test_sigma_conditions_carry_thresholds(self):
        by_id = {s["id"]: s for s in self.specs}
        self.assertIn("count(userPrincipalName) by ipAddress >= 5",
                      generate_sigma(by_id["password-spray"]))
        self.assertIn("count() by userPrincipalName, ipAddress >= 8",
                      generate_sigma(by_id["brute-force"]))
        self.assertIn("count() by userPrincipalName >= 5",
                      generate_sigma(by_id["mfa-fatigue"]))
        self.assertIn("timeframe: 10m", generate_sigma(by_id["mfa-fatigue"]))

    def test_sigma_uuid_is_deterministic(self):
        spec = self.specs[0]
        self.assertEqual(generate_sigma(spec), generate_sigma(spec))

    def test_committed_sigma_matches_generation(self):
        for spec in self.specs:
            committed = (ROOT / "sigma" / "generated" / f"{spec['id']}.yml").read_text()
            self.assertEqual(committed, generate_sigma(spec), spec["id"])


class EquivalenceTests(unittest.TestCase):
    def test_compiled_config_equals_detection_config_defaults(self):
        self.assertEqual(load_compiled_config(), DetectionConfig())

    def test_generated_rules_json_contents(self):
        payload = json.loads(
            (ROOT / "defenderforge" / "generated_rules.json").read_text())
        self.assertEqual(sorted(payload["rules"]), sorted(RULE_IDS))
        self.assertEqual(payload["detection_config"]["mfa_fatigue_count"], 5)
        self.assertEqual(payload["rules"]["password-spray"]["mitre"]["technique_id"],
                         "T1110.003")

    def _fires(self, events, rule_id):
        return [d for d in run_all(events, load_compiled_config())
                if d.rule_id == rule_id]

    def test_password_spray_threshold_boundary(self):
        spec = {s["id"]: s for s in load_specs(SPECS_DIR)}["password-spray"]
        threshold = spec["aggregation"]["threshold"]
        below = [make_event(user=f"user{i}@contoso.example", minutes=i)
                 for i in range(threshold - 1)]
        at = [make_event(user=f"user{i}@contoso.example", minutes=i)
              for i in range(threshold)]
        self.assertEqual(self._fires(below, "password-spray"), [])
        self.assertEqual(len(self._fires(at, "password-spray")), 1)

    def test_brute_force_threshold_boundary(self):
        spec = {s["id"]: s for s in load_specs(SPECS_DIR)}["brute-force"]
        threshold = spec["aggregation"]["threshold"]
        below = [make_event(minutes=i) for i in range(threshold - 1)]
        at = [make_event(minutes=i) for i in range(threshold)]
        self.assertEqual(self._fires(below, "brute-force"), [])
        self.assertEqual(len(self._fires(at, "brute-force")), 1)

    def test_mfa_fatigue_threshold_boundary(self):
        spec = {s["id"]: s for s in load_specs(SPECS_DIR)}["mfa-fatigue"]
        threshold = spec["aggregation"]["threshold"]
        below = [make_event(error=500121, minutes=i) for i in range(threshold - 1)]
        at = [make_event(error=500121, minutes=i) for i in range(threshold)]
        self.assertEqual(self._fires(below, "mfa-fatigue"), [])
        self.assertEqual(len(self._fires(at, "mfa-fatigue")), 1)


class CompileDriftTests(unittest.TestCase):
    def _compile_tmp(self, tmp):
        out = Path(tmp)
        return compile_all(SPECS_DIR, out / "kql", out / "sigma",
                           out / "generated_rules.json"), out

    def test_compile_all_writes_all_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            written, out = self._compile_tmp(tmp)
            self.assertEqual(len(written), 17)  # 8 KQL + 8 Sigma + 1 Python config
            self.assertEqual(len(list((out / "kql").glob("*.kql"))), 8)
            self.assertEqual(len(list((out / "sigma").glob("*.yml"))), 8)
            self.assertTrue((out / "generated_rules.json").exists())

    def test_compile_is_deterministic(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            self._compile_tmp(a)
            self._compile_tmp(b)
            for path in sorted(Path(a).rglob("*")):
                if path.is_file():
                    rel = path.relative_to(a)
                    self.assertEqual(path.read_bytes(), (Path(b) / rel).read_bytes(), rel)

    def test_check_detects_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, out = self._compile_tmp(tmp)
            args = (SPECS_DIR, out / "kql", out / "sigma", out / "generated_rules.json")
            self.assertEqual(check_drift(*args), [])
            target = out / "kql" / "brute-force.kql"
            target.write_text(target.read_text() + "// hand edit\n")
            drifted = check_drift(*args)
            self.assertEqual(len(drifted), 1)
            self.assertIn("brute-force.kql", drifted[0])

    def test_check_detects_missing_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            drifted = check_drift(SPECS_DIR, out / "kql", out / "sigma",
                                  out / "generated_rules.json")
            self.assertEqual(len(drifted), 17)


if __name__ == "__main__":
    unittest.main()
