"""Detection rules over Entra ID sign-in events.

Each rule is a pure function ``(events, config) -> list[Detection]`` so it
can be unit-tested in isolation. Thresholds live in :class:`DetectionConfig`
and can be overridden by callers. MITRE ATT&CK mapping is attached to every
finding. These are lab heuristics inspired by Microsoft Defender / Entra ID
Protection concepts — not a replacement for them.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import timedelta
from typing import Iterable, Optional

from .geo import haversine_km, implied_speed_kmh
from .models import Detection, SignInEvent

LEGACY_CLIENT_APPS = {
    "imap", "pop3", "smtp", "authenticated smtp",
    "exchange activesync", "other clients",
}
MFA_FAILURE_CODES = {50074, 50076, 500121}


@dataclass
class DetectionConfig:
    """Overridable thresholds for every rule (defaults = lab values)."""

    impossible_travel_min_distance_km: float = 500.0
    impossible_travel_max_speed_kmh: float = 900.0
    mfa_fatigue_count: int = 5
    mfa_fatigue_window_minutes: int = 10
    password_spray_distinct_users: int = 5
    password_spray_window_minutes: int = 30
    password_spray_max_per_user: int = 3  # "low per-user count"
    brute_force_count: int = 8
    brute_force_window_minutes: int = 15
    token_replay_window_minutes: int = 60
    success_after_failures_count: int = 5
    success_after_failures_window_minutes: int = 30
    # Legacy-auth is aggregated per user+client+IP over this window so a
    # success and a failure minutes apart produce ONE detection event
    # (with attempts/successes in evidence), not duplicate rows.
    legacy_auth_window_minutes: int = 60
    # Distributed variants (added after mutation testing showed per-IP
    # grouping evaded by IP rotation): same rule, tenant/user-wide
    # aggregation with a higher bar to limit false positives.
    password_spray_distributed_distinct_users: int = 8
    password_spray_distributed_min_ips: int = 3

    def __post_init__(self):
        for name, value in vars(self).items():
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
                raise ValueError(f"DetectionConfig.{name} must be a positive number, got {value!r}")


def _sorted(events: Iterable[SignInEvent]) -> list[SignInEvent]:
    return sorted(
        [e for e in events if e.created_at is not None],
        key=lambda e: e.created_at,
    )


def _user_key(e: SignInEvent) -> str:
    """Normalized identity grouping key.

    Entra ID UPNs are case-insensitive, so grouping must be too —
    otherwise varying UPN casing splits one account into several
    groups and evades every per-user threshold (found by the mutation
    suite in mutation.py). Display values elsewhere stay untouched.
    """
    return e.user.strip().lower()


def _window_clusters(events: list[SignInEvent], window: timedelta, min_count: int):
    """Yield non-overlapping clusters of >=min_count events within window.

    Events must be time-sorted and share the grouping key already. After a
    cluster is emitted, scanning resumes after it, so one burst produces
    one detection instead of one per sliding position.
    """
    i = 0
    while i < len(events):
        j = i
        while j < len(events) and events[j].created_at - events[i].created_at <= window:
            j += 1
        cluster = events[i:j]
        if len(cluster) >= min_count:
            yield cluster
            i = j
        else:
            i += 1


# 1 ---------------------------------------------------------------------
def detect_impossible_travel(events, config: DetectionConfig) -> list[Detection]:
    by_user: dict[str, list[SignInEvent]] = defaultdict(list)
    for e in _sorted(events):
        if e.is_success and e.has_location:
            by_user[_user_key(e)].append(e)
    out = []
    for user, evs in by_user.items():
        for prev, cur in zip(evs, evs[1:]):
            distance = haversine_km(prev.latitude, prev.longitude, cur.latitude, cur.longitude)
            if distance <= config.impossible_travel_min_distance_km:
                continue
            delta = (cur.created_at - prev.created_at).total_seconds()
            speed = implied_speed_kmh(distance, delta)
            if speed is not None and speed <= config.impossible_travel_max_speed_kmh:
                continue
            out.append(Detection(
                rule_id="impossible-travel",
                title="Impossible travel between successful sign-ins",
                severity="high",
                mitre_tactic="TA0001 Initial Access",
                mitre_technique_id="T1078",
                mitre_technique_name="Valid Accounts",
                user=user, ip=cur.ip_address, timestamp=cur.created_at,
                evidence={
                    "from_city": prev.city, "from_country": prev.country,
                    "to_city": cur.city, "to_country": cur.country,
                    "distance_km": round(distance, 1),
                    "delta_minutes": round(delta / 60.0, 1),
                    "implied_speed_kmh": round(speed, 1) if speed is not None else None,
                    "previous_ip": prev.ip_address,
                },
                description=(
                    f"{user} signed in successfully in {prev.city or prev.country} then "
                    f"{cur.city or cur.country} {round(delta/60)} min later "
                    f"({round(distance)} km), faster than plausible travel."
                ),
            ))
    return out


# 2 ---------------------------------------------------------------------
def _is_mfa_failure(e: SignInEvent) -> bool:
    if e.error_code in MFA_FAILURE_CODES:
        return True
    for detail in e.authentication_details or []:
        if isinstance(detail, dict):
            text = " ".join(str(detail.get(k, "")) for k in
                            ("resultDetail", "authenticationStepResultDetail", "succeeded")).lower()
            if ("denied" in text or "push" in text) and e.is_failure:
                return True
    if isinstance(e.mfa_detail, dict):
        text = str(e.mfa_detail).lower()
        if ("denied" in text or "push" in text) and e.is_failure:
            return True
    return False


def detect_mfa_fatigue(events, config: DetectionConfig) -> list[Detection]:
    by_user: dict[str, list[SignInEvent]] = defaultdict(list)
    for e in _sorted(events):
        if _is_mfa_failure(e):
            by_user[_user_key(e)].append(e)
    out = []
    window = timedelta(minutes=config.mfa_fatigue_window_minutes)
    for user, evs in by_user.items():
        for cluster in _window_clusters(evs, window, config.mfa_fatigue_count):
            out.append(Detection(
                rule_id="mfa-fatigue",
                title="Possible MFA fatigue (repeated push denials/failures)",
                severity="high",
                mitre_tactic="TA0006 Credential Access",
                mitre_technique_id="T1621",
                mitre_technique_name="Multi-Factor Authentication Request Generation",
                user=user, ip=cluster[-1].ip_address, timestamp=cluster[-1].created_at,
                evidence={
                    "mfa_failures": len(cluster),
                    "window_minutes": config.mfa_fatigue_window_minutes,
                    "error_codes": sorted({e.error_code for e in cluster if e.error_code}),
                    "ips": sorted({e.ip_address for e in cluster if e.ip_address}),
                },
                description=(
                    f"{len(cluster)} MFA push failures/denials for {user} within "
                    f"{config.mfa_fatigue_window_minutes} minutes — consistent with "
                    "an attacker spamming approval requests."
                ),
            ))
    return out


# 3 ---------------------------------------------------------------------
def detect_password_spray(events, config: DetectionConfig) -> list[Detection]:
    by_ip: dict[str, list[SignInEvent]] = defaultdict(list)
    for e in _sorted(events):
        if e.is_failure and e.ip_address:
            by_ip[e.ip_address].append(e)
    out = []
    window = timedelta(minutes=config.password_spray_window_minutes)
    for ip, evs in by_ip.items():
        i = 0
        while i < len(evs):
            j = i
            while j < len(evs) and evs[j].created_at - evs[i].created_at <= window:
                j += 1
            cluster = evs[i:j]
            counts = Counter(_user_key(e) for e in cluster)
            if (len(counts) >= config.password_spray_distinct_users
                    and max(counts.values()) <= config.password_spray_max_per_user):
                out.append(Detection(
                    rule_id="password-spray",
                    title="Possible password spray from a single IP",
                    severity="high",
                    mitre_tactic="TA0006 Credential Access",
                    mitre_technique_id="T1110.003",
                    mitre_technique_name="Brute Force: Password Spraying",
                    user="", ip=ip, timestamp=cluster[-1].created_at,
                    evidence={
                        "distinct_users": len(counts),
                        "failures": len(cluster),
                        "window_minutes": config.password_spray_window_minutes,
                        "targeted_users": sorted(counts),
                        "max_failures_per_user": max(counts.values()),
                    },
                    description=(
                        f"{ip} failed sign-ins against {len(counts)} distinct users "
                        f"within {config.password_spray_window_minutes} minutes with a "
                        "low per-user count — the classic spray pattern."
                    ),
                ))
                i = j
            elif len(counts) >= config.password_spray_distinct_users:
                # Enough distinct users but per-user count is too high:
                # this burst is brute-force shaped, not a spray. Skip the
                # whole window so a sub-window cannot re-trigger as spray.
                i = j
            else:
                i += 1
    # Distributed spray: many IPs, many users, low per-user count.
    # Higher distinct-user bar + >=3 IPs limits false positives from
    # ordinary tenant-wide typo noise; skipped if a single-IP spray
    # already fired in an overlapping window (avoid double alerting).
    failures=[e for e in _sorted(events) if e.is_failure and e.ip_address]
    fired_windows=[d.timestamp for d in out]
    i=0
    while i < len(failures):
        j=i
        while j < len(failures) and failures[j].created_at-failures[i].created_at<=window:
            j+=1
        cluster=failures[i:j]
        counts=Counter(_user_key(e) for e in cluster)
        ips={e.ip_address for e in cluster}
        if (len(counts)>=config.password_spray_distributed_distinct_users
                and len(ips)>=config.password_spray_distributed_min_ips
                and max(counts.values())<=config.password_spray_max_per_user
                and not any(abs((t-cluster[-1].created_at).total_seconds())<=window.total_seconds() for t in fired_windows)):
            out.append(Detection(
                rule_id="password-spray",
                title="Possible distributed password spray (multiple IPs)",
                severity="high", mitre_tactic="TA0006 Credential Access",
                mitre_technique_id="T1110.003",
                mitre_technique_name="Brute Force: Password Spraying",
                user="", ip=cluster[-1].ip_address, timestamp=cluster[-1].created_at,
                evidence={"distinct_users":len(counts),"distinct_ips":len(ips),
                          "failures":len(cluster),"window_minutes":config.password_spray_window_minutes,
                          "targeted_users":sorted(counts),"aggregation":"distributed"},
                description=(f"{len(ips)} IPs failed sign-ins against {len(counts)} distinct users "
                             f"within {config.password_spray_window_minutes} minutes with a low "
                             "per-user count — distributed password-spray pattern.")))
            i=j
        else:
            i+=1
    return out


# 4 ---------------------------------------------------------------------
def detect_brute_force(events, config: DetectionConfig) -> list[Detection]:
    groups: dict[tuple, list[SignInEvent]] = defaultdict(list)
    for e in _sorted(events):
        if e.is_failure:
            groups[(_user_key(e), e.ip_address)].append(e)
    out = []
    window = timedelta(minutes=config.brute_force_window_minutes)
    for (user, ip), evs in groups.items():
        for cluster in _window_clusters(evs, window, config.brute_force_count):
            out.append(Detection(
                rule_id="brute-force",
                title="Brute-force sign-in failures for one account",
                severity="medium",
                mitre_tactic="TA0006 Credential Access",
                mitre_technique_id="T1110.001",
                mitre_technique_name="Brute Force: Password Guessing",
                user=user, ip=ip, timestamp=cluster[-1].created_at,
                evidence={
                    "failures": len(cluster),
                    "window_minutes": config.brute_force_window_minutes,
                    "error_codes": sorted({e.error_code for e in cluster if e.error_code}),
                },
                description=(
                    f"{len(cluster)} failed sign-ins for {user} from {ip or 'unknown IP'} "
                    f"within {config.brute_force_window_minutes} minutes."
                ),
            ))
    # Distributed brute force: same account, many IPs (IP rotation evades
    # per-IP grouping — mutation-testing finding). Emit only when >=2 IPs
    # contribute and no single-IP cluster already covered the burst.
    by_user: dict[str, list[SignInEvent]] = defaultdict(list)
    for e in _sorted(events):
        if e.is_failure:
            by_user[_user_key(e)].append(e)
    covered={(d.user, d.timestamp) for d in out}
    for user, evs in by_user.items():
        for cluster in _window_clusters(evs, window, config.brute_force_count):
            ips=sorted({e.ip_address for e in cluster if e.ip_address})
            if len(ips)<2 or (user, cluster[-1].created_at) in covered:
                continue
            if any(d.user==user and abs((d.timestamp-cluster[-1].created_at).total_seconds())<=window.total_seconds() for d in out):
                continue
            out.append(Detection(
                rule_id="brute-force",
                title="Distributed brute-force failures for one account (multiple IPs)",
                severity="high", mitre_tactic="TA0006 Credential Access",
                mitre_technique_id="T1110.001",
                mitre_technique_name="Brute Force: Password Guessing",
                user=user, ip=cluster[-1].ip_address, timestamp=cluster[-1].created_at,
                evidence={"failures":len(cluster),"distinct_ips":len(ips),"ips":ips,
                          "window_minutes":config.brute_force_window_minutes,
                          "aggregation":"distributed",
                          "error_codes":sorted({e.error_code for e in cluster if e.error_code})},
                description=(f"{len(cluster)} failed sign-ins for {user} from {len(ips)} distinct IPs "
                             f"within {config.brute_force_window_minutes} minutes — distributed "
                             "password guessing (per-IP thresholds evaded by rotation).")))
    return out


# 5 ---------------------------------------------------------------------
def detect_legacy_auth(events, config: DetectionConfig) -> list[Detection]:
    """One detection per user+IP per window (not per event).

    A success and a failure minutes apart are one finding with
    attempts/successes/failures in evidence — this fixes duplicate
    legacy-auth rows (the demo previously showed 9 events from 8 rules).
    Severity: medium if any attempt succeeded, low if all failed.
    """
    groups: dict[tuple, list[SignInEvent]] = defaultdict(list)
    for e in _sorted(events):
        if e.client_app.strip().lower() in LEGACY_CLIENT_APPS:
            groups[(_user_key(e), e.ip_address)].append(e)
    out = []
    window = timedelta(minutes=config.legacy_auth_window_minutes)
    for (user, ip), evs in groups.items():
        i = 0
        while i < len(evs):
            j = i
            while j < len(evs) and evs[j].created_at - evs[i].created_at <= window:
                j += 1
            cluster = evs[i:j]
            successes = sum(1 for e in cluster if e.is_success)
            first = cluster[0]
            out.append(Detection(
                rule_id="legacy-auth",
                title=f"Legacy authentication protocol used ({first.client_app})",
                severity="medium" if successes else "low",
                mitre_tactic="TA0001 Initial Access",
                mitre_technique_id="T1078",
                mitre_technique_name="Valid Accounts",
                user=first.user, ip=ip, timestamp=cluster[-1].created_at,
                evidence={
                    "client_app": first.client_app, "client_apps": sorted({e.client_app for e in cluster}), "attempts": len(cluster),
                    "successes": successes, "failures": len(cluster) - successes,
                    "window_minutes": config.legacy_auth_window_minutes,
                    "app": first.app_display_name,
                    "note": "Legacy protocols (IMAP/POP3/SMTP/EAS) cannot enforce MFA.",
                },
                description=(
                    f"{first.user} used legacy protocol {first.client_app} "
                    f"{len(cluster)} time(s) ({successes} successful) within "
                    f"{config.legacy_auth_window_minutes} minutes; legacy auth "
                    "bypasses MFA and should be blocked by Conditional Access."
                ),
            ))
            i = j
    return out


# 6 ---------------------------------------------------------------------
def detect_risky_signin(events, config: DetectionConfig) -> list[Detection]:
    out = []
    for e in _sorted(events):
        level = e.risk_level.strip().lower()
        state = e.risk_state.strip().lower()
        if level in {"high", "medium"} and e.is_success and state not in {"remediated", "dismissed"}:
            out.append(Detection(
                rule_id="risky-signin",
                title=f"Successful {level}-risk sign-in not remediated",
                severity="critical" if level == "high" else "high",
                mitre_tactic="TA0001 Initial Access",
                mitre_technique_id="T1078",
                mitre_technique_name="Valid Accounts",
                user=e.user, ip=e.ip_address, timestamp=e.created_at,
                evidence={
                    "risk_level": level,
                    "risk_state": e.risk_state or "none",
                    "conditional_access_status": e.conditional_access_status,
                    "city": e.city, "country": e.country,
                },
                description=(
                    f"{e.user} completed a {level}-risk sign-in from {e.ip_address} "
                    "and the risk was not remediated or dismissed."
                ),
            ))
    return out


# 7 ---------------------------------------------------------------------
def detect_token_replay(events, config: DetectionConfig) -> list[Detection]:
    by_session: dict[str, list[SignInEvent]] = defaultdict(list)
    for e in _sorted(events):
        if e.session_id:
            by_session[e.session_id].append(e)
    out = []
    window = timedelta(minutes=config.token_replay_window_minutes)
    for session_id, evs in by_session.items():
        i = 0
        emitted = False
        while i < len(evs) and not emitted:
            cluster = [e for e in evs[i:] if e.created_at - evs[i].created_at <= window]
            ips = sorted({e.ip_address for e in cluster if e.ip_address})
            if len(ips) >= 2:
                last = cluster[-1]
                out.append(Detection(
                    rule_id="token-replay",
                    title="Same session/token seen from multiple IPs",
                    severity="critical",
                    mitre_tactic="TA0005 Defense Evasion",
                    mitre_technique_id="T1550.001",
                    mitre_technique_name="Use Alternate Authentication Material: Application Access Token",
                    user=last.user, ip=last.ip_address, timestamp=last.created_at,
                    evidence={
                        "session_id": session_id,
                        "distinct_ips": ips,
                        "events": len(cluster),
                        "window_minutes": config.token_replay_window_minutes,
                        "users": sorted({_user_key(e) for e in cluster}),
                    },
                    description=(
                        f"Session {session_id} for {last.user} appeared from "
                        f"{len(ips)} distinct IPs within "
                        f"{config.token_replay_window_minutes} minutes — possible token theft/replay."
                    ),
                ))
                emitted = True
            i += 1
    return out


# 8 ---------------------------------------------------------------------
def detect_success_after_failures(events, config: DetectionConfig) -> list[Detection]:
    by_user: dict[str, list[SignInEvent]] = defaultdict(list)
    for e in _sorted(events):
        by_user[_user_key(e)].append(e)
    out = []
    window = timedelta(minutes=config.success_after_failures_window_minutes)
    for user, evs in by_user.items():
        last_emitted_failure_time = None
        for idx, e in enumerate(evs):
            if not e.is_success:
                continue
            prior = [p for p in evs[:idx]
                     if p.is_failure and e.created_at - p.created_at <= window]
            # Dedup: consecutive successes after the same failure burst
            # are one finding, unless new failures occurred since.
            if prior and last_emitted_failure_time is not None and prior[-1].created_at <= last_emitted_failure_time:
                continue
            if len(prior) >= config.success_after_failures_count:
                last_emitted_failure_time = prior[-1].created_at
                out.append(Detection(
                    rule_id="success-after-failures",
                    title="Successful sign-in after repeated failures",
                    severity="high",
                    mitre_tactic="TA0006 Credential Access",
                    mitre_technique_id="T1110",
                    mitre_technique_name="Brute Force",
                    user=user, ip=e.ip_address, timestamp=e.created_at,
                    evidence={
                        "prior_failures": len(prior),
                        "window_minutes": config.success_after_failures_window_minutes,
                        "failure_ips": sorted({p.ip_address for p in prior if p.ip_address}),
                    },
                    description=(
                        f"{user} succeeded after {len(prior)} failures within "
                        f"{config.success_after_failures_window_minutes} minutes — "
                        "verify this was the legitimate user."
                    ),
                ))
    return out


ALL_RULES = [
    detect_impossible_travel,
    detect_mfa_fatigue,
    detect_password_spray,
    detect_brute_force,
    detect_legacy_auth,
    detect_risky_signin,
    detect_token_replay,
    detect_success_after_failures,
]

RULE_IDS = [
    "impossible-travel", "mfa-fatigue", "password-spray", "brute-force",
    "legacy-auth", "risky-signin", "token-replay", "success-after-failures",
]


def run_all(events: Iterable[SignInEvent],
            config: Optional[DetectionConfig] = None) -> list[Detection]:
    """Run every rule; findings sorted by timestamp then rule id."""
    cfg = config or DetectionConfig()
    event_list = list(events)
    findings: list[Detection] = []
    for rule in ALL_RULES:
        findings.extend(rule(event_list, cfg))
    findings.sort(key=lambda d: (d.timestamp is None, d.timestamp, d.rule_id))
    return findings
