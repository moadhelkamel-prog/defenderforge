"""Synthetic demo dataset — clearly labelled, safe to publish.

Every user is ``@contoso.example`` and every IP is from the RFC 5737
documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
Scenarios are constructed so each of the eight detections fires at least
once, alongside ordinary successful traffic that fires none. This data
is invented for the lab; it is not telemetry from any real tenant.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .models import SignInEvent
from .parser import parse_signins

BASE = datetime(2026, 1, 15, 8, 0, tzinfo=timezone.utc)

CITIES = {
    "Casablanca": ("Casablanca", "MA", 33.5731, -7.5898),
    "Rabat": ("Rabat", "MA", 34.0209, -6.8416),
    "Agadir": ("Agadir", "MA", 30.4278, -9.5981),
    "Paris": ("Paris", "FR", 48.8566, 2.3522),
    "Madrid": ("Madrid", "ES", 40.4168, -3.7038),
}


def _event(seq, minutes, user, ip, city="Casablanca", error=0, client="Browser",
           risk="none", risk_state="none", session="", app="Microsoft 365",
           auth_details=None, failure=""):
    name, country, lat, lon = CITIES[city]
    return {
        "id": f"synthetic-{seq:04d}",
        "createdDateTime": (BASE + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "userPrincipalName": f"{user}@contoso.example",
        "userDisplayName": user.title(),
        "ipAddress": ip,
        "location": {"city": name, "countryOrRegion": country,
                     "geoCoordinates": {"latitude": lat, "longitude": lon}},
        "status": {"errorCode": error, "failureReason": failure},
        "clientAppUsed": client,
        "authenticationRequirement": "multiFactorAuthentication" if error == 0 else "singleFactorAuthentication",
        "riskLevelAggregated": risk,
        "riskState": risk_state,
        "conditionalAccessStatus": "success" if error == 0 else "failure",
        "sessionId": session,
        "appDisplayName": app,
        "authenticationDetails": auth_details or [],
    }


def generate_raw() -> list[dict]:
    """Raw Entra-shaped synthetic records (what examples/ ships)."""
    raw: list[dict] = []
    seq = 0

    def add(*args, **kwargs):
        nonlocal seq
        seq += 1
        raw.append(_event(seq, *args, **kwargs))

    # --- Normal traffic (no detection expected) -------------------------
    for i, (user, ip, city) in enumerate([
        ("alice", "192.0.2.10", "Casablanca"),
        ("bob", "192.0.2.11", "Rabat"),
        ("alice", "192.0.2.10", "Casablanca"),
        ("mallory-normal", "198.51.100.20", "Agadir"),
        ("bob", "192.0.2.11", "Rabat"),
    ]):
        add(i * 17, user, ip, city=city, session=f"sess-normal-{user}-{i}")
    add(40, "alice", "192.0.2.10", error=50126, failure="Invalid username or password")  # one typo

    # --- 1. Impossible travel: Casablanca -> Paris in 30 min ------------
    add(60, "carol", "192.0.2.30", city="Casablanca", session="sess-carol-1")
    add(90, "carol", "203.0.113.30", city="Paris", session="sess-carol-2")

    # --- 2. MFA fatigue: 6 push denials in 10 min -----------------------
    for i in range(6):
        add(120 + i, "dave", "203.0.113.40", error=500121,
            failure="MFA push denied",
            auth_details=[{"authenticationMethod": "Mobile app notification",
                           "resultDetail": "MFA push denied by user"}])

    # --- 3. Password spray: one IP, 6 distinct users, 1 failure each ----
    for i, user in enumerate(["erin", "fred", "gina", "hassan", "ines", "karim"]):
        add(180 + i * 3, user, "203.0.113.50", error=50126,
            failure="Invalid username or password")

    # --- 4. Brute force: 9 failures, same user+IP, 15 min ---------------
    for i in range(9):
        add(240 + i, "frank", "198.51.100.60", error=50126,
            failure="Invalid username or password")

    # --- 5. Legacy auth: IMAP + POP3 ------------------------------------
    add(300, "grace", "192.0.2.70", client="IMAP", app="Office 365 Exchange Online")
    add(310, "grace", "192.0.2.70", client="POP3", error=50126,
        failure="Invalid username or password", app="Office 365 Exchange Online")

    # --- 6. Risky sign-in: high risk, success, not remediated -----------
    add(330, "heidi", "203.0.113.80", city="Madrid", risk="high", risk_state="atRisk")
    add(340, "heidi", "192.0.2.80", city="Madrid", risk="medium", risk_state="remediated")  # negative control

    # --- 7. Token replay: same sessionId from two IPs -------------------
    add(360, "ivan", "192.0.2.90", session="sess-ivan-shared")
    add(375, "ivan", "203.0.113.90", session="sess-ivan-shared")

    # --- 8. Success after failures: 6 failures then success -------------
    for i in range(6):
        add(420 + i * 2, "judy", "198.51.100.100", error=50126,
            failure="Invalid username or password")
    add(435, "judy", "198.51.100.100", session="sess-judy-1")

    raw.sort(key=lambda r: r["createdDateTime"])
    return raw


def generate_events() -> list[SignInEvent]:
    """Parsed synthetic events."""
    return parse_signins(generate_raw())


def seed_demo(db) -> tuple[list[SignInEvent], list]:
    """Insert synthetic events + their detections into a DefenderDB."""
    from .detections import run_all

    events = generate_events()
    detections = run_all(events)
    db.insert_events(events)
    db.insert_detections(detections)
    return events, detections
