import csv
import io
import json
import tempfile
import unittest
from pathlib import Path

from defenderforge.db import DefenderDB
from defenderforge.demo import generate_events, seed_demo
from defenderforge.detections import run_all
from defenderforge.report import (detections_to_csv, detections_to_json,
                                  summarise, write_report)


class TestDB(unittest.TestCase):
    def setUp(self):
        self.db = DefenderDB(":memory:")
        self.events, self.detections = seed_demo(self.db)

    def tearDown(self):
        self.db.close()

    def test_insert_and_query_events(self):
        stored = self.db.query_events()
        self.assertEqual(len(stored), len(self.events))
        self.assertEqual(stored[0].user, self.events[0].user)

    def test_query_events_by_user(self):
        stored = self.db.query_events(user="carol@contoso.example")
        self.assertEqual(len(stored), 2)

    def test_query_detections_filters(self):
        self.assertEqual(len(self.db.query_detections()), len(self.detections))
        crit = self.db.query_detections(severity="critical")
        self.assertTrue(crit and all(d.severity == "critical" for d in crit))
        spray = self.db.query_detections(rule_id="password-spray")
        self.assertEqual(len(spray), 1)
        self.assertEqual(spray[0].mitre_technique_id, "T1110.003")

    def test_stats_shape(self):
        stats = self.db.stats()
        self.assertEqual(stats["total_events"], len(self.events))
        self.assertEqual(stats["total_detections"], len(self.detections))
        self.assertEqual(sum(stats["by_severity"].values()), len(self.detections))
        self.assertTrue(stats["top_users"] and stats["top_ips"])
        self.assertTrue(stats["timeline_by_hour"])
        self.assertTrue(stats["by_tactic"])

    def test_clear(self):
        self.db.clear()
        self.assertEqual(self.db.stats()["total_events"], 0)

    def test_file_db_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.db"
            with DefenderDB(path) as db:
                seed_demo(db)
            with DefenderDB(path) as db:
                self.assertGreater(db.stats()["total_detections"], 0)


class TestReport(unittest.TestCase):
    def setUp(self):
        self.detections = run_all(generate_events())

    def test_json_export(self):
        data = json.loads(detections_to_json(self.detections))
        self.assertEqual(len(data), len(self.detections))
        self.assertIn("mitre_technique_id", data[0])
        self.assertIn("evidence", data[0])

    def test_csv_export(self):
        rows = list(csv.DictReader(io.StringIO(detections_to_csv(self.detections))))
        self.assertEqual(len(rows), len(self.detections))
        self.assertIn("rule_id", rows[0])

    def test_write_report_formats_and_bad_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            j = write_report(self.detections, Path(tmp) / "r.json")
            c = write_report(self.detections, Path(tmp) / "r.csv")
            self.assertTrue(j.exists() and c.exists())
            with self.assertRaises(ValueError):
                write_report(self.detections, Path(tmp) / "r.xml")

    def test_summarise(self):
        text = summarise(self.detections, total_events=42)
        self.assertIn("Detections", text)
        self.assertIn("42", text)


if __name__ == "__main__":
    unittest.main()
