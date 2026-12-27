"""Mocked tests for Graph ingestion — no network, no real tenant/secrets."""
import unittest

from defenderforge.graph_ingest import (GraphConfig, GraphIngestError,
                                        fetch_signins, fetch_token)
from defenderforge.parser import parse_signins
from defenderforge.detections import run_all

CFG = GraphConfig("tenant-example", "client-example", "secret-example")


def fake_post(url, form):
    assert form["grant_type"] == "client_credentials"
    return {"access_token": "mock-token", "expires_in": 3600}


class TestGraphIngest(unittest.TestCase):
    def test_from_env_missing_raises_without_secret(self):
        with self.assertRaises(GraphIngestError) as ctx:
            GraphConfig.from_env({})
        self.assertIn("DEFENDERFORGE_TENANT_ID", str(ctx.exception))

    def test_token_failure_hides_secret(self):
        def boom(url, form):
            raise OSError("network down")
        with self.assertRaises(GraphIngestError) as ctx:
            fetch_token(CFG, post_form=boom)
        self.assertNotIn("secret-example", str(ctx.exception))

    def test_pagination_and_pipeline(self):
        pages = [
            {"value": [{"userPrincipalName": "grace@contoso.example",
                        "createdDateTime": "2026-01-15T13:00:00Z",
                        "clientAppUsed": "IMAP", "ipAddress": "192.0.2.70",
                        "status": {"errorCode": 0}}],
             "@odata.nextLink": "https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=x"},
            {"value": [{"userPrincipalName": "grace@contoso.example",
                        "createdDateTime": "2026-01-15T13:10:00Z",
                        "clientAppUsed": "POP3", "ipAddress": "192.0.2.70",
                        "status": {"errorCode": 50126}}]},
        ]
        records = fetch_signins(CFG, post_form=fake_post,
                                get_json=lambda url, token: pages.pop(0))
        self.assertEqual(len(records), 2)
        dets = run_all(parse_signins(records))
        self.assertEqual([d.rule_id for d in dets], ["legacy-auth"])  # aggregated

    def test_page_cap_and_bad_payload(self):
        def endless(url, token):
            return {"value": [{}], "@odata.nextLink": "https://graph.microsoft.com/next"}
        self.assertEqual(len(fetch_signins(CFG, max_pages=3, post_form=fake_post,
                                           get_json=endless)), 3)
        with self.assertRaises(GraphIngestError):
            fetch_signins(CFG, post_form=fake_post,
                          get_json=lambda u, t: {"error": {"code": "Forbidden"}})


if __name__ == "__main__":
    unittest.main()
