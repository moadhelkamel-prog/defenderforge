"""Dashboard token auth (DEFENDERFORGE_DASHBOARD_TOKEN) + Graph URL allowlist."""
import os
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

from defenderforge.dashboard import make_server
from defenderforge.db import DefenderDB
from defenderforge.demo import seed_demo
from defenderforge.graph_ingest import GraphIngestError, _validate_url

TOKEN = "test-token-not-a-real-secret"


class _Server:
    def __init__(self, auth_token):
        self.db = DefenderDB(":memory:")
        seed_demo(self.db)
        self.server = make_server(self.db, host="127.0.0.1", port=0,
                                  auth_token=auth_token)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def get(self, path, headers=None):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}",
                                     headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.db.close()


class TestDashboardAuthEnabled(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = _Server(TOKEN)

    @classmethod
    def tearDownClass(cls):
        cls.srv.close()

    def test_no_token_is_401(self):
        self.assertEqual(self.srv.get("/")[0], 401)
        self.assertEqual(self.srv.get("/api/stats")[0], 401)

    def test_wrong_token_is_401(self):
        status, _ = self.srv.get("/", {"Authorization": "Bearer wrong"})
        self.assertEqual(status, 401)
        self.assertEqual(self.srv.get("/?token=wrong")[0], 401)

    def test_bearer_header_ok(self):
        status, body = self.srv.get("/", {"Authorization": f"Bearer {TOKEN}"})
        self.assertEqual(status, 200)
        self.assertIn("DefenderForge", body)

    def test_query_token_ok(self):
        self.assertEqual(self.srv.get(f"/api/stats?token={TOKEN}")[0], 200)

    def test_health_stays_open(self):
        self.assertEqual(self.srv.get("/health")[0], 200)


class TestDashboardAuthDisabled(unittest.TestCase):
    def test_unset_env_keeps_open_behaviour(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            srv = _Server(None)  # None -> read env (unset -> disabled)
        try:
            self.assertEqual(srv.get("/")[0], 200)
        finally:
            srv.close()

    def test_env_token_is_picked_up(self):
        with mock.patch.dict(os.environ,
                             {"DEFENDERFORGE_DASHBOARD_TOKEN": TOKEN}):
            srv = _Server(None)
        try:
            self.assertEqual(srv.get("/")[0], 401)
            self.assertEqual(
                srv.get("/", {"Authorization": f"Bearer {TOKEN}"})[0], 200)
        finally:
            srv.close()


class TestGraphUrlAllowlist(unittest.TestCase):
    def test_allowed_microsoft_https(self):
        _validate_url("https://graph.microsoft.com/v1.0/auditLogs/signIns")
        _validate_url("https://login.microsoftonline.com/t/oauth2/v2.0/token")

    def test_rejects_http_and_foreign_hosts(self):
        for url in ("http://graph.microsoft.com/v1.0",
                    "https://evil.example/graph.microsoft.com",
                    "file:///etc/passwd"):
            with self.assertRaises(GraphIngestError):
                _validate_url(url)


if __name__ == "__main__":
    unittest.main()
