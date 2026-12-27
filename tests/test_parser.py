import unittest

from defenderforge.parser import parse_event, parse_signins, parse_timestamp

RECORD = {
    "id": "abc", "createdDateTime": "2026-01-15T09:00:00Z",
    "userPrincipalName": "alice@contoso.example", "userDisplayName": "Alice",
    "ipAddress": "192.0.2.10",
    "location": {"city": "Casablanca", "countryOrRegion": "MA",
                 "geoCoordinates": {"latitude": 33.5731, "longitude": -7.5898}},
    "status": {"errorCode": 0, "failureReason": ""},
    "clientAppUsed": "Browser", "authenticationRequirement": "multiFactorAuthentication",
    "riskLevelAggregated": "none", "riskState": "none",
    "conditionalAccessStatus": "success", "sessionId": "s1",
    "appDisplayName": "Microsoft 365",
}


class TestParser(unittest.TestCase):
    def test_list_input(self):
        events = parse_signins([RECORD])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].user, "alice@contoso.example")
        self.assertTrue(events[0].is_success)

    def test_graph_envelope(self):
        events = parse_signins({"value": [RECORD, RECORD]})
        self.assertEqual(len(events), 2)

    def test_single_object(self):
        self.assertEqual(len(parse_signins(RECORD)), 1)

    def test_empty_and_garbage(self):
        self.assertEqual(parse_signins([]), [])
        self.assertEqual(parse_signins({"nope": 1}), [])
        self.assertEqual(parse_signins(None), [])

    def test_missing_fields_tolerated(self):
        e = parse_event({"userPrincipalName": "x@contoso.example"})
        self.assertEqual(e.ip_address, "")
        self.assertIsNone(e.error_code)
        self.assertFalse(e.is_success)
        self.assertFalse(e.is_failure)
        self.assertFalse(e.has_location)

    def test_non_dict_record(self):
        e = parse_event("garbage")
        self.assertEqual(e.user, "unknown")

    def test_failure_and_token_id_alias(self):
        rec = dict(RECORD, status={"errorCode": 50126, "failureReason": "bad password"})
        rec.pop("sessionId"); rec["tokenId"] = "tok-1"
        e = parse_event(rec)
        self.assertTrue(e.is_failure)
        self.assertEqual(e.session_id, "tok-1")
        self.assertEqual(e.failure_reason, "bad password")

    def test_timestamp_z_and_offset_and_bad(self):
        self.assertIsNotNone(parse_timestamp("2026-01-15T09:00:00Z"))
        dt = parse_timestamp("2026-01-15T10:00:00+01:00")
        self.assertEqual(dt.hour, 9)  # normalised to UTC
        self.assertIsNone(parse_timestamp("not-a-date"))
        self.assertIsNone(parse_timestamp(None))

    def test_events_sorted_by_time(self):
        later = dict(RECORD, id="2", createdDateTime="2026-01-15T10:00:00Z")
        events = parse_signins([later, RECORD])
        self.assertEqual(events[0].id, "abc")

    def test_string_coordinates_coerced(self):
        rec = dict(RECORD, location={"city": "X", "countryOrRegion": "MA",
                   "geoCoordinates": {"latitude": "33.5", "longitude": "-7.5"}})
        e = parse_event(rec)
        self.assertAlmostEqual(e.latitude, 33.5)


if __name__ == "__main__":
    unittest.main()
