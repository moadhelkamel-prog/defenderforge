import unittest
from datetime import datetime, timedelta, timezone

from defenderforge.detections import DetectionConfig, run_all
from defenderforge.models import SignInEvent

BASE = datetime(2026, 1, 15, 8, 0, tzinfo=timezone.utc)
CASA = (33.5731, -7.5898)
PARIS = (48.8566, 2.3522)
RABAT = (34.0209, -6.8416)


def ev(minutes=0, user="alice@contoso.example", ip="192.0.2.10", error=0,
       coords=CASA, city="Casablanca", client="Browser", risk="none",
       risk_state="none", session="", details=None):
    return SignInEvent(
        id=f"{user}-{minutes}-{error}", created_at=BASE + timedelta(minutes=minutes),
        user_principal_name=user, ip_address=ip, city=city,
        latitude=coords[0] if coords else None,
        longitude=coords[1] if coords else None,
        error_code=error, client_app=client, risk_level=risk,
        risk_state=risk_state, session_id=session,
        authentication_details=details or [])


def rules(events, config=None):
    return [d.rule_id for d in run_all(events, config)]


class TestImpossibleTravel(unittest.TestCase):
    def test_positive(self):
        events = [ev(0), ev(30, ip="203.0.113.10", coords=PARIS, city="Paris")]
        self.assertIn("impossible-travel", rules(events))

    def test_negative_plausible_travel(self):
        # Casablanca -> Paris in 4 hours is a normal flight.
        events = [ev(0), ev(240, ip="203.0.113.10", coords=PARIS, city="Paris")]
        self.assertNotIn("impossible-travel", rules(events))

    def test_negative_short_distance(self):
        events = [ev(0), ev(5, coords=RABAT, city="Rabat")]
        self.assertNotIn("impossible-travel", rules(events))

    def test_negative_failure_ignored(self):
        events = [ev(0), ev(30, error=50126, coords=PARIS, city="Paris")]
        self.assertNotIn("impossible-travel", rules(events))


class TestMfaFatigue(unittest.TestCase):
    def test_positive_error_code(self):
        events = [ev(i, error=500121) for i in range(6)]
        self.assertIn("mfa-fatigue", rules(events))

    def test_positive_denied_detail(self):
        details = [{"resultDetail": "MFA push denied by user"}]
        events = [ev(i, error=50074, details=details) for i in range(5)]
        self.assertIn("mfa-fatigue", rules(events))

    def test_negative_below_threshold(self):
        events = [ev(i, error=500121) for i in range(4)]
        self.assertNotIn("mfa-fatigue", rules(events))

    def test_negative_spread_out(self):
        events = [ev(i * 20, error=500121) for i in range(6)]
        self.assertNotIn("mfa-fatigue", rules(events))


class TestPasswordSpray(unittest.TestCase):
    def test_positive(self):
        events = [ev(i * 2, user=f"u{i}@contoso.example", ip="203.0.113.50", error=50126)
                  for i in range(6)]
        self.assertIn("password-spray", rules(events))

    def test_negative_few_users(self):
        events = [ev(i, user=f"u{i}@contoso.example", ip="203.0.113.50", error=50126)
                  for i in range(3)]
        self.assertNotIn("password-spray", rules(events))

    def test_negative_high_per_user_is_not_spray(self):
        # 5 users x 5 failures each = brute force shape, not spray.
        events = [ev(i, user=f"u{i % 5}@contoso.example", ip="203.0.113.50", error=50126)
                  for i in range(25)]
        self.assertNotIn("password-spray", rules(events))


class TestBruteForce(unittest.TestCase):
    def test_positive(self):
        events = [ev(i, ip="198.51.100.60", error=50126) for i in range(9)]
        self.assertIn("brute-force", rules(events))

    def test_negative_below_threshold(self):
        events = [ev(i, ip="198.51.100.60", error=50126) for i in range(7)]
        self.assertNotIn("brute-force", rules(events))

    def test_distributed_different_ips_detected(self):
        # Audit upgrade: per-user distributed aggregation catches IP
        # rotation that previously evaded per-IP grouping.
        events = [ev(i, ip=f"198.51.100.{60 + i}", error=50126) for i in range(9)]
        self.assertIn("brute-force", rules(events))


class TestLegacyAuth(unittest.TestCase):
    def test_positive_success_and_attempt(self):
        self.assertIn("legacy-auth", rules([ev(0, client="IMAP")]))
        self.assertIn("legacy-auth", rules([ev(0, client="Exchange ActiveSync", error=50126)]))

    def test_negative_modern_client(self):
        self.assertNotIn("legacy-auth", rules([ev(0, client="Browser")]))
        self.assertNotIn("legacy-auth", rules([ev(0, client="Mobile Apps and Desktop clients")]))


class TestRiskySignin(unittest.TestCase):
    def test_positive_high_and_medium(self):
        self.assertIn("risky-signin", rules([ev(0, risk="high", risk_state="atRisk")]))
        self.assertIn("risky-signin", rules([ev(0, risk="medium", risk_state="confirmedCompromised")]))

    def test_negative_remediated_dismissed_failed_low(self):
        self.assertNotIn("risky-signin", rules([ev(0, risk="high", risk_state="remediated")]))
        self.assertNotIn("risky-signin", rules([ev(0, risk="high", risk_state="dismissed")]))
        self.assertNotIn("risky-signin", rules([ev(0, risk="high", error=50126)]))
        self.assertNotIn("risky-signin", rules([ev(0, risk="low", risk_state="atRisk")]))


class TestTokenReplay(unittest.TestCase):
    def test_positive(self):
        events = [ev(0, session="s1"), ev(20, ip="203.0.113.90", session="s1")]
        self.assertIn("token-replay", rules(events))

    def test_negative_same_ip(self):
        events = [ev(0, session="s1"), ev(20, session="s1")]
        self.assertNotIn("token-replay", rules(events))

    def test_negative_outside_window(self):
        events = [ev(0, session="s1"), ev(180, ip="203.0.113.90", session="s1")]
        self.assertNotIn("token-replay", rules(events))

    def test_negative_no_session(self):
        events = [ev(0), ev(20, ip="203.0.113.90")]
        self.assertNotIn("token-replay", rules(events))


class TestSuccessAfterFailures(unittest.TestCase):
    def test_positive(self):
        events = [ev(i * 2, error=50126) for i in range(6)] + [ev(15)]
        self.assertIn("success-after-failures", rules(events))

    def test_negative_few_failures(self):
        events = [ev(i * 2, error=50126) for i in range(3)] + [ev(15)]
        self.assertNotIn("success-after-failures", rules(events))

    def test_negative_old_failures(self):
        events = [ev(i * 2, error=50126) for i in range(6)] + [ev(300)]
        self.assertNotIn("success-after-failures", rules(events))


class TestConfigAndMetadata(unittest.TestCase):
    def test_threshold_override(self):
        events = [ev(i, ip="198.51.100.60", error=50126) for i in range(4)]
        self.assertNotIn("brute-force", rules(events))
        cfg = DetectionConfig(brute_force_count=4)
        self.assertIn("brute-force", rules(events, cfg))

    def test_every_detection_has_mitre_and_severity(self):
        events = [ev(0, client="IMAP", risk="high", risk_state="atRisk")]
        for d in run_all(events):
            self.assertTrue(d.mitre_tactic.startswith("TA"))
            self.assertTrue(d.mitre_technique_id.startswith("T"))
            self.assertIn(d.severity, {"critical", "high", "medium", "low"})
            self.assertTrue(d.description)
            self.assertIsInstance(d.evidence, dict)

    def test_normal_traffic_no_detections(self):
        events = [ev(0), ev(60), ev(120, user="bob@contoso.example")]
        self.assertEqual(run_all(events), [])


if __name__ == "__main__":
    unittest.main()
