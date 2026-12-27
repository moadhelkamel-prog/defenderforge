"""Tests for IOC matching, STIX, incidents, HTML report, OpenAPI,
repo hygiene, Pages demo, FR/EN i18n and the plugin loader.

All data here is synthetic (@contoso.example, RFC 5737 IPs, fake hash).
"""
import json
import tempfile
import threading
import unittest
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from defenderforge.api_spec import ENDPOINTS, openapi_document
from defenderforge.cli import main as cli_main
from defenderforge.dashboard import make_server, render_api_docs, render_html
from defenderforge.db import DefenderDB
from defenderforge.demo import generate_events, seed_demo
from defenderforge.incidents import (apply_suppressions, build_incidents,
                                     deduplicate, group_incidents,
                                     load_suppressions, parse_suppressions)
from defenderforge.ioc import IOC, load_iocs, match_iocs, parse_iocs_csv, parse_iocs_json
from defenderforge.models import Detection, SignInEvent
from defenderforge.parser import parse_event
from defenderforge.plugins import load_and_run, load_plugins, run_plugins
from defenderforge.report_html import render_html_report, report_from_db
from defenderforge.stix import build_bundle, indicator_pattern, validate_bundle

ROOT = Path(__file__).resolve().parent.parent
BASE = datetime(2026, 1, 15, 8, 0, tzinfo=timezone.utc)


def det(rule="r1", user="alice@contoso.example", ip="192.0.2.10",
        severity="high", minutes=0, technique="T1078"):
    return Detection(rule_id=rule, title=f"{rule} title", severity=severity,
                     mitre_tactic="TA0001 Initial Access",
                     mitre_technique_id=technique,
                     mitre_technique_name="Valid Accounts",
                     user=user, ip=ip, timestamp=BASE + timedelta(minutes=minutes),
                     description=f"{rule} for {user}")


def event(user="alice@contoso.example", ip="192.0.2.10", hour=8, error=0, raw_extra=None):
    raw = {"id": "synthetic-test", "createdDateTime": f"2026-01-15T{hour:02d}:00:00Z",
           "userPrincipalName": user, "ipAddress": ip,
           "status": {"errorCode": error}, "appDisplayName": "Microsoft 365"}
    raw.update(raw_extra or {})
    return parse_event(raw)


class TestIOC(unittest.TestCase):
    def test_load_synthetic_json_labelled(self):
        iocs = load_iocs(ROOT / "examples" / "iocs_synthetic.json")
        self.assertEqual(len(iocs), 4)
        data = json.loads((ROOT / "examples" / "iocs_synthetic.json").read_text())
        self.assertTrue(data["synthetic"])
        self.assertIn("SYNTHETIC", data["note"])

    def test_parse_json_list_and_object(self):
        rec = [{"type": "ip", "value": "203.0.113.9", "severity": "low"}]
        self.assertEqual(parse_iocs_json(json.dumps(rec))[0].value, "203.0.113.9")
        self.assertEqual(parse_iocs_json(json.dumps({"iocs": rec}))[0].severity, "low")

    def test_parse_csv(self):
        iocs = parse_iocs_csv("type,value,source,severity,description\n"
                              "domain,Evil.Example,feed,critical,look-alike\n")
        self.assertEqual(iocs[0].value, "evil.example")
        self.assertEqual(iocs[0].severity, "critical")

    def test_invalid_ioc_rejected(self):
        with self.assertRaises(ValueError):
            IOC(type="url", value="https://evil.example")
        with self.assertRaises(ValueError):
            parse_iocs_csv("foo,bar\n1,2\n")

    def test_match_ip_on_demo_events(self):
        iocs = load_iocs(ROOT / "examples" / "iocs_synthetic.json")
        matches = match_iocs(generate_events(), iocs)
        self.assertEqual(len(matches), 15)  # 6 spray + 9 brute-force events
        self.assertTrue(all(d.rule_id == "ioc-match" for d in matches))
        self.assertTrue(all(d.mitre_technique_id == "T1078" for d in matches))

    def test_match_domain_upn_and_app(self):
        iocs = [IOC(type="domain", value="evil.example", severity="critical")]
        by_upn = match_iocs([event(user="mallory@evil.example")], iocs)
        self.assertEqual(len(by_upn), 1)
        self.assertEqual(by_upn[0].severity, "critical")
        by_app = match_iocs([event(raw_extra={"appDomain": "evil.example"})], iocs)
        self.assertEqual(len(by_app), 1)
        self.assertEqual(match_iocs([event()], iocs), [])

    def test_match_hash_maps_t1105(self):
        digest = "a" * 64
        iocs = [IOC(type="hash", value=digest)]
        matches = match_iocs([event(raw_extra={"fileHash": digest})], iocs)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].mitre_technique_id, "T1105")


class TestSTIX(unittest.TestCase):
    def setUp(self):
        self.detections = [det(), det(rule="r2", minutes=30, severity="critical")]
        self.iocs = [IOC(type="ip", value="192.0.2.10", source="synthetic-feed")]

    def test_bundle_structure_valid(self):
        bundle = build_bundle(self.detections, iocs=self.iocs,
                              incidents=group_incidents(self.detections))
        self.assertEqual(bundle["type"], "bundle")
        self.assertEqual(validate_bundle(bundle), [])
        types = {o["type"] for o in bundle["objects"]}
        self.assertTrue({"identity", "indicator", "observed-data",
                         "report", "relationship", "ipv4-addr"} <= types)

    def test_spec_version_and_deterministic_ids(self):
        a = build_bundle(self.detections, iocs=self.iocs)
        b = build_bundle(self.detections, iocs=self.iocs)
        self.assertEqual([o["id"] for o in a["objects"]],
                         [o["id"] for o in b["objects"]])
        self.assertTrue(all(o["spec_version"] == "2.1" for o in a["objects"]))

    def test_indicator_patterns(self):
        self.assertIn("ipv4-addr:value", indicator_pattern(IOC(type="ip", value="192.0.2.1")))
        self.assertIn("domain-name:value",
                      indicator_pattern(IOC(type="domain", value="evil.example")))
        self.assertIn("SHA-256", indicator_pattern(IOC(type="hash", value="b" * 64)))

    def test_bundle_without_iocs_derives_indicators(self):
        bundle = build_bundle(self.detections)
        self.assertEqual(validate_bundle(bundle), [])
        indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
        self.assertTrue(indicators)

    def test_validate_catches_broken_bundle(self):
        bundle = build_bundle(self.detections)
        bundle["objects"][1]["spec_version"] = "2.0"
        self.assertTrue(validate_bundle(bundle))
        self.assertTrue(validate_bundle({"type": "nope"}))


class TestIncidents(unittest.TestCase):
    def test_group_same_user_within_window(self):
        incidents = group_incidents([det(minutes=0), det(rule="r2", minutes=30),
                                     det(user="bob@contoso.example",
                                         ip="198.51.100.5", minutes=10)])
        self.assertEqual(len(incidents), 2)
        self.assertEqual(max(len(i.detections) for i in incidents), 2)

    def test_group_same_ip_different_users(self):
        incidents = group_incidents([det(minutes=0),
                                     det(user="bob@contoso.example", minutes=20)])
        self.assertEqual(len(incidents), 1)
        self.assertEqual(len(incidents[0].users), 2)

    def test_outside_window_not_grouped(self):
        incidents = group_incidents([det(minutes=0), det(minutes=300)],
                                    window_minutes=60)
        self.assertEqual(len(incidents), 2)

    def test_severity_is_max_and_timeline_sorted(self):
        incidents = group_incidents([det(minutes=30, severity="critical"),
                                     det(rule="r2", minutes=0, severity="low")])
        self.assertEqual(incidents[0].severity, "critical")
        stamps = [e["timestamp"] for e in incidents[0].timeline]
        self.assertEqual(stamps, sorted(stamps))
        self.assertTrue(incidents[0].id.startswith("INC-"))

    def test_dedup_within_window(self):
        kept, dropped = deduplicate([det(minutes=0), det(minutes=10), det(minutes=200)],
                                    window_minutes=60)
        self.assertEqual((len(kept), len(dropped)), (2, 1))

    def test_suppression_globs_and_reason(self):
        rules = parse_suppressions([{"rule_id": "legacy-*", "user": "*@contoso.example",
                                     "reason": "known client"}])
        kept, suppressed = apply_suppressions(
            [det(rule="legacy-auth"), det(rule="brute-force")], rules)
        self.assertEqual(len(kept), 1)
        self.assertEqual(suppressed[0]["reason"], "known client")

    def test_load_suppressions_example_and_pipeline(self):
        rules = load_suppressions(ROOT / "examples" / "suppressions_synthetic.json")
        db = DefenderDB(":memory:")
        _, detections = seed_demo(db)
        incidents, stats = build_incidents(detections, suppressions=rules)
        self.assertEqual(stats["suppressed"], 1)  # grace legacy-auth aggregated to one event
        self.assertTrue(incidents)
        db.close()


class TestHTMLReport(unittest.TestCase):
    def setUp(self):
        self.db = DefenderDB(":memory:")
        seed_demo(self.db)

    def tearDown(self):
        self.db.close()

    def test_report_content(self):
        body = report_from_db(self.db)
        for needle in ("Summary", "Incidents and timelines", "All detections",
                       "MITRE ATT", "Synthetic data notice", "Assumptions"):
            self.assertIn(needle, body)

    def test_print_css_and_no_external_assets(self):
        body = report_from_db(self.db)
        self.assertIn("@media print", body)
        self.assertIn("@page", body)
        self.assertNotIn("http://cdn", body)
        self.assertNotIn("<script", body)
        self.assertNotIn('src="http', body)

    def test_report_escapes_values(self):
        evil = det(user="<script>alert(1)</script>@contoso.example")
        body = render_html_report({"total_events": 1}, [evil])
        self.assertNotIn("<script>alert(1)</script>", body)
        self.assertIn("&lt;script&gt;", body)


class TestOpenAPIAndDocs(unittest.TestCase):
    def test_openapi_file_matches_generator(self):
        on_disk = json.loads((ROOT / "docs" / "openapi.json").read_text())
        self.assertEqual(on_disk, openapi_document())
        self.assertTrue(on_disk["openapi"].startswith("3.0"))
        for path in ("/", "/api/stats", "/api/detections", "/health",
                     "/api/incidents", "/api/docs", "/api/openapi.json"):
            self.assertIn(path, on_disk["paths"])

    def test_api_docs_page_lists_endpoints_no_cdn(self):
        body = render_api_docs()
        for _m, path, _s, _p in ENDPOINTS:
            self.assertIn(path, body)
        self.assertNotIn("://cdn", body.lower())
        self.assertNotIn("<script", body.lower())


class TestHygieneAndPages(unittest.TestCase):
    def test_codeql_workflow(self):
        text = (ROOT / ".github/workflows/codeql.yml").read_text()
        self.assertIn("codeql-action/init", text)
        self.assertIn("languages: python", text)
        self.assertIn("security-events: write", text)

    def test_dependabot(self):
        text = (ROOT / ".github/dependabot.yml").read_text()
        self.assertIn("package-ecosystem: pip", text)
        self.assertIn("package-ecosystem: github-actions", text)
        self.assertEqual(text.count("interval: weekly"), 4)  # pip, actions, docker, terraform

    def test_pre_commit_config(self):
        text = (ROOT / ".pre-commit-config.yaml").read_text()
        for hook in ("trailing-whitespace", "end-of-file-fixer",
                     "check-json", "check-yaml"):
            self.assertIn(hook, text)

    def test_pages_workflow_and_demo_file(self):
        text = (ROOT / ".github/workflows/pages.yml").read_text()
        for needle in ("upload-pages-artifact", "deploy-pages",
                       "pages: write", "id-token: write", "docs/demo"):
            self.assertIn(needle, text)
        demo = (ROOT / "docs/demo/index.html").read_text()
        self.assertIn("DefenderForge", demo)
        self.assertIn("Synthetic demo data", demo)
        readme = (ROOT / "docs/demo/README.md").read_text()
        self.assertIn("Settings", readme)
        self.assertIn("GitHub Actions", readme)


class TestI18nAndDashboardEndpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = DefenderDB(":memory:")
        seed_demo(cls.db)
        cls.server = make_server(cls.db, host="127.0.0.1", port=0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.db.close()

    def get(self, path):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=5) as r:
            return r.status, r.read().decode()

    def test_english_default_and_toggle_links(self):
        body = render_html(self.db.stats(), self.db.query_detections())
        self.assertIn("Sign-in events", body)
        self.assertIn("/?lang=fr", body)
        self.assertIn("Incidents", body)

    def test_french_labels(self):
        body = render_html(self.db.stats(), self.db.query_detections(), lang="fr")
        self.assertIn("Événements de connexion", body)
        self.assertIn("Détections par gravité", body)
        self.assertIn('<html lang="fr">', body)
        self.assertIn("données de démonstration synthétiques", body.lower())

    def test_unknown_lang_falls_back_to_en(self):
        body = render_html(self.db.stats(), [], lang="de")
        self.assertIn('<html lang="en">', body)

    def test_http_lang_incidents_docs_openapi(self):
        status, body = self.get("/?lang=fr")
        self.assertEqual(status, 200)
        self.assertIn("Connexions réussies", body)
        status, body = self.get("/api/incidents")
        incidents = json.loads(body)
        self.assertTrue(incidents and incidents[0]["timeline"])
        status, body = self.get("/api/docs")
        self.assertIn("/api/incidents", body)
        status, body = self.get("/api/openapi.json")
        self.assertTrue(json.loads(body)["openapi"].startswith("3.0"))


class TestPlugins(unittest.TestCase):
    def test_example_plugin_loads(self):
        rules, errors = load_plugins(ROOT / "plugins")
        self.assertEqual(errors, [])
        self.assertEqual([r.rule_id for r in rules], ["plugin-off-hours-admin"])

    def test_example_rule_fires_off_hours_admin_only(self):
        events = [event(user="admin@contoso.example", hour=2),
                  event(user="admin@contoso.example", hour=10),
                  event(user="alice@contoso.example", hour=2),
                  event(user="admin@contoso.example", hour=3, error=50126)]
        detections, errors = load_and_run(events, ROOT / "plugins")
        self.assertEqual(errors, [])
        self.assertEqual(len(detections), 1)
        self.assertEqual(detections[0].rule_id, "plugin-off-hours-admin")

    def test_bad_plugin_isolated_not_fatal(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "broken.py").write_text("raise RuntimeError('boom')\n")
            Path(tmp, "good.py").write_text(
                "def register():\n    return lambda events: []\n")
            Path(tmp, "no_contract.py").write_text("X = 1\n")
            rules, errors = load_plugins(tmp)
            self.assertEqual(len(rules), 1)
            self.assertEqual(len(errors), 2)
            detections, run_errors = run_plugins([event()], rules)
            self.assertEqual((detections, run_errors), ([], []))

    def test_plugin_runtime_error_isolated(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "explodes.py").write_text(
                "def detect(events):\n    raise ValueError('nope')\n"
                "RULE = {'rule_id': 'x', 'detect': detect}\n")
            detections, errors = load_and_run([event()], tmp)
            self.assertEqual(detections, [])
            self.assertEqual(len(errors), 1)
            self.assertIn("explodes", errors[0]["plugin"])

    def test_missing_plugins_dir_reported(self):
        rules, errors = load_plugins(ROOT / "does-not-exist")
        self.assertEqual(rules, [])
        self.assertEqual(len(errors), 1)


class TestCLIExpansion(unittest.TestCase):
    def test_analyze_iocs_and_plugins(self):
        rc = cli_main(["analyze", str(ROOT / "examples/signins_synthetic.json"),
                       "--iocs", str(ROOT / "examples/iocs_synthetic.json"),
                       "--plugins", str(ROOT / "plugins")])
        self.assertEqual(rc, 0)

    def test_incidents_export_stix_export_demo_report_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            self.assertEqual(cli_main(["incidents", "--format", "json"]), 0)
            bundle = tmp / "bundle.json"
            self.assertEqual(cli_main(["export-stix", "-o", str(bundle)]), 0)
            self.assertEqual(validate_bundle(json.loads(bundle.read_text())), [])
            demo = tmp / "demo.html"
            self.assertEqual(cli_main(["export-demo", "--out", str(demo),
                                       "--lang", "fr"]), 0)
            self.assertIn("synthétiques", demo.read_text().lower())
            db_path = tmp / "demo.db"
            self.assertEqual(cli_main(["demo", "--db", str(db_path)]), 0)
            report = tmp / "report.html"
            self.assertEqual(cli_main(["report", "--db", str(db_path),
                                       "--format", "html",
                                       "--output", str(report)]), 0)
            self.assertIn("@media print", report.read_text())
            stix_out = tmp / "report.json"
            self.assertEqual(cli_main(["report", "--db", str(db_path),
                                       "--format", "stix",
                                       "--output", str(stix_out)]), 0)
            self.assertEqual(json.loads(stix_out.read_text())["type"], "bundle")


if __name__ == "__main__":
    unittest.main()
