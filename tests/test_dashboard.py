import json
import threading
import unittest
import urllib.error
import urllib.request

from defenderforge.dashboard import (make_server, render_detections_svg,
                                     render_html, render_overview_svg)
from defenderforge.db import DefenderDB
from defenderforge.demo import seed_demo
from defenderforge.models import Detection


class TestDashboardHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = DefenderDB(":memory:")
        seed_demo(cls.db)
        cls.server = make_server(cls.db, host="127.0.0.1", port=0)  # ephemeral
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
            return r.status, r.headers.get_content_type(), r.read().decode()

    def test_index_html(self):
        status, ctype, body = self.get("/")
        self.assertEqual(status, 200)
        self.assertEqual(ctype, "text/html")
        self.assertIn("DefenderForge", body)
        self.assertIn("<svg", body)
        self.assertIn("Synthetic demo data", body)
        self.assertNotIn("http://cdn", body)
        self.assertNotIn("https://cdn", body)

    def test_api_stats(self):
        status, ctype, body = self.get("/api/stats")
        data = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(ctype, "application/json")
        self.assertGreater(data["total_detections"], 0)
        self.assertIn("by_severity", data)

    def test_api_detections_and_filter(self):
        _, _, body = self.get("/api/detections")
        self.assertGreater(len(json.loads(body)), 0)
        _, _, body = self.get("/api/detections?severity=critical")
        data = json.loads(body)
        self.assertTrue(data and all(d["severity"] == "critical" for d in data))

    def test_health_and_404(self):
        status, _, _ = self.get("/health")
        self.assertEqual(status, 200)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.get("/nope")
        self.assertEqual(ctx.exception.code, 404)


class TestDashboardRendering(unittest.TestCase):
    def test_html_escaping(self):
        evil = Detection(rule_id="x", title="<script>alert(1)</script>",
                         severity="high", mitre_tactic="TA0001",
                         mitre_technique_id="T1078", mitre_technique_name="Valid Accounts",
                         user="<b>evil</b>@contoso.example", ip="192.0.2.1",
                         description="<script>bad</script>")
        stats = {"total_events": 1, "total_detections": 1, "successful_signins": 1,
                 "failed_signins": 0, "by_severity": {"high": 1},
                 "by_tactic": {"TA0001": 1}, "timeline_by_hour": [],
                 "top_users": [], "top_ips": []}
        body = render_html(stats, [evil])
        self.assertNotIn("<script>alert(1)</script>", body)
        self.assertIn("&lt;script&gt;", body)

    def test_svg_previews_labelled_synthetic(self):
        db = DefenderDB(":memory:")
        _, detections = seed_demo(db)
        overview = render_overview_svg(db.stats())
        table = render_detections_svg(detections)
        for svg in (overview, table):
            self.assertTrue(svg.startswith("<svg"))
            self.assertIn("Synthetic demo data", svg)
        db.close()


if __name__ == "__main__":
    unittest.main()
