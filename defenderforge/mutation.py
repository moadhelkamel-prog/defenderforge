"""Detection mutation testing: adversary variants vs. the detection engine.

Borrowed from software mutation testing (mutate the program, check whether
the test suite notices) and applied to detections: mutate a synthetic
attack scenario the way an adversary adapting to a known rule would —
rotate IPs, slow down, skim under the threshold — then measure which
detections still fire.

Everything here is a SYNTHETIC lab measurement: invented users
(``@contoso.example``), RFC 5737 documentation IPs, deterministic seeds.
A resilience score says how this engine's thresholds/grouping behave
against these six named variants; it is NOT a measure of real-world
detection efficacy. A variant that evades is a finding to tune against
(e.g. distributed attacks need tenant-wide aggregation, not per-IP
grouping), not a failure of the exercise.

Resilience score formula
------------------------
For each scenario, ``score = variants_still_detected / total_variants``
where "detected" means the scenario's expected rule fired (any other
rule firing is reported in ``detections_fired`` but does not count).
The per-detection score aggregates the same fraction over every
scenario whose expected rule is that detection, and the overall score
is detected variant cells / total variant cells across the suite.
The unmutated baseline is reported separately and is not counted as a
variant.
"""
from __future__ import annotations

import copy
import random
from dataclasses import dataclass
from datetime import timedelta
from typing import Callable, Optional

from .demo import BASE, CITIES
from .detections import DetectionConfig, run_all
from .models import SignInEvent

SYNTHETIC_LABEL = (
    "Synthetic lab measurement — invented users/IPs, deterministic seed. "
    "Not real-world detection efficacy."
)

# RFC 5737 documentation ranges only.
_IP_POOL = [f"203.0.113.{n}" for n in range(10, 60)] + \
           [f"198.51.100.{n}" for n in range(10, 60)]


def _event(seq: int, minutes: float, user: str, ip: str, city: str = "Casablanca",
           error: int = 0, failure: str = "") -> SignInEvent:
    name, country, lat, lon = CITIES[city]
    return SignInEvent(
        id=f"mutation-{seq:04d}",
        created_at=BASE + timedelta(minutes=minutes),
        user_principal_name=user,
        user_display_name=user.split("@")[0].title(),
        ip_address=ip, city=name, country=country,
        latitude=lat, longitude=lon,
        error_code=error, failure_reason=failure,
        client_app="Browser",
        authentication_requirement=(
            "multiFactorAuthentication" if error == 0
            else "singleFactorAuthentication"),
        risk_level="none", risk_state="none",
        conditional_access_status="success" if error == 0 else "failure",
        app_display_name="Microsoft 365",
    )


# ---------------------------------------------------------------------------
# Baseline scenarios (deterministic; each fires exactly its expected rule)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    expected_rule: str
    description: str
    build: Callable[[], list]


def _brute_force() -> list:
    # 12 failures, one user + one IP, 1/minute (threshold: 8 in 15 min).
    return [_event(i, i, "frank@contoso.example", "198.51.100.60",
                   error=50126, failure="Invalid username or password")
            for i in range(12)]


def _password_spray() -> list:
    # 10 distinct users x 2 failures each, one IP, 1/minute
    # (threshold: >=5 distinct users in 30 min, <=3 failures per user).
    users = [f"user{n:02d}@contoso.example" for n in range(10)]
    events, seq = [], 0
    for _round in range(2):
        for user in users:
            events.append(_event(seq, seq, user, "203.0.113.50",
                                 error=50126,
                                 failure="Invalid username or password"))
            seq += 1
    return events


def _mfa_fatigue() -> list:
    # 6 MFA push denials in 6 minutes (threshold: 5 in 10 min; kept below
    # the brute-force count of 8 so only mfa-fatigue fires at baseline).
    return [_event(i, i, "dave@contoso.example", "203.0.113.40",
                   error=500121, failure="MFA push denied")
            for i in range(6)]


def _impossible_travel() -> list:
    # Casablanca -> Paris successes 30 minutes apart (~1,900 km).
    return [
        _event(0, 0, "carol@contoso.example", "192.0.2.30", city="Casablanca"),
        _event(1, 30, "carol@contoso.example", "203.0.113.30", city="Paris"),
    ]


SCENARIOS = [
    Scenario("brute-force-burst", "Brute-force burst", "brute-force",
             "12 failed sign-ins for one account from one IP in 12 minutes.",
             _brute_force),
    Scenario("password-spray", "Password spray", "password-spray",
             "One IP failing against 10 distinct users, 2 failures each, "
             "within 20 minutes.", _password_spray),
    Scenario("mfa-fatigue", "MFA fatigue", "mfa-fatigue",
             "6 MFA push denials for one account in 6 minutes.", _mfa_fatigue),
    Scenario("impossible-travel", "Impossible travel", "impossible-travel",
             "Successful sign-ins in Casablanca then Paris 30 minutes apart.",
             _impossible_travel),
]


# ---------------------------------------------------------------------------
# Mutations. Each takes (events, scenario, rng, config) and returns a new
# event list; inputs are never modified. The rng only makes cosmetic
# choices (which pool IPs, which casing pattern, which legit users) that
# cannot change whether the expected rule fires, so scores are stable
# across seeds while the concrete variants differ.
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Mutation:
    id: str
    title: str
    description: str
    evasion_intent: str
    apply: Callable[[list, Scenario, random.Random, DetectionConfig], list]


def _clone(events: list) -> list:
    return [copy.deepcopy(e) for e in events]


def _mut_ip_rotation(events, scenario, rng, config):
    """Rotate the source IP every 2 attempts from a small reused pool."""
    out = _clone(events)
    pool = rng.sample(_IP_POOL, 8)
    for i, e in enumerate(out):
        e.ip_address = pool[(i // 2) % len(pool)]
    return out


def _mut_slow_down(events, scenario, rng, config):
    """Stretch every inter-event gap 30x, beyond the detection windows."""
    out = _clone(events)
    if not out:
        return out
    base = min(e.created_at for e in out)
    for e in out:
        e.created_at = base + (e.created_at - base) * 30
    return out


def _mut_username_casing(events, scenario, rng, config):
    """Vary UPN casing per attempt (UPNs are case-insensitive in Entra ID).

    This should NOT evade anything if the engine normalizes identity
    before grouping; it is a resilience check on that normalization.
    """
    out = _clone(events)
    transforms = [str.upper, str.lower,
                  lambda s: s.title(), lambda s: s.swapcase()]
    for i, e in enumerate(out):
        # Deterministic rotation guarantees mixed casing within a burst;
        # the rng only picks the starting offset.
        e.user_principal_name = transforms[(i + rng.randrange(4)) % 4](
            e.user_principal_name.lower())
    return out


def _mut_distributed_sources(events, scenario, rng, config):
    """Every attempt from a fresh IP: many sources, ~1 attempt each."""
    out = _clone(events)
    pool = rng.sample(_IP_POOL, len(out))
    for e, ip in zip(out, pool):
        e.ip_address = ip
    return out


def _mut_interleaved_legit(events, scenario, rng, config):
    """Mix ordinary legitimate traffic into the attack (noise)."""
    out = _clone(events)
    if not out:
        return out
    start = min(e.created_at for e in out)
    span = max((e.created_at - start).total_seconds() / 60.0 for e in out)
    legit_users = rng.sample(
        [f"legit{n}@contoso.example" for n in range(12)], 6)
    seq = 9000
    for i, user in enumerate(legit_users):
        minute = (span * (i + 1) / (len(legit_users) + 1)) if span else i * 5
        # Mostly successes; one ordinary typo failure, from its own IP so
        # it cannot join (or dilute) the attack's per-IP grouping.
        error = 50126 if i == 2 else 0
        legit = _event(seq + i, 0, user, f"192.0.2.{20 + i}",
                       error=error,
                       failure="Invalid username or password" if error else "")
        legit.created_at = start + timedelta(minutes=minute)
        out.append(legit)
    out.sort(key=lambda e: e.created_at)
    return out


def _mut_threshold_skimming(events, scenario, rng, config):
    """Repeat bursts of exactly threshold-1, spaced beyond the window.

    Scenario-aware by necessity: "just under the limit" means a different
    quantity per rule (failures, distinct users, MFA denials, speed).
    """
    cfg = config
    if scenario.id == "brute-force-burst":
        n = cfg.brute_force_count - 1
        gap = cfg.brute_force_window_minutes + 15
        return [_event(b * n + i, b * gap + i, "frank@contoso.example",
                       "198.51.100.60", error=50126,
                       failure="Invalid username or password")
                for b in range(2) for i in range(n)]
    if scenario.id == "password-spray":
        n = cfg.password_spray_distinct_users - 1
        gap = cfg.password_spray_window_minutes + 10
        users = [f"user{i:02d}@contoso.example" for i in range(n)]
        return [_event(b * n + i, b * gap + i, user, "203.0.113.50",
                       error=50126, failure="Invalid username or password")
                for b in range(2) for i, user in enumerate(users)]
    if scenario.id == "mfa-fatigue":
        n = cfg.mfa_fatigue_count - 1
        gap = cfg.mfa_fatigue_window_minutes + 10
        return [_event(b * n + i, b * gap + i, "dave@contoso.example",
                       "203.0.113.40", error=500121,
                       failure="MFA push denied")
                for b in range(2) for i in range(n)]
    if scenario.id == "impossible-travel":
        # Same route, timed so the implied speed sits just under the
        # limit (~1,900 km in 150 min is ~760 km/h < 900 km/h).
        return [
            _event(0, 0, "carol@contoso.example", "192.0.2.30",
                   city="Casablanca"),
            _event(1, 150, "carol@contoso.example", "203.0.113.30",
                   city="Paris"),
        ]
    return _clone(events)


MUTATIONS = [
    Mutation("ip-rotation", "IP rotation",
             "Rotate the source IP every 2 attempts from a small pool.",
             "Break per-IP (and per user+IP) grouping while keeping the "
             "attack fast.", _mut_ip_rotation),
    Mutation("slow-down", "Slow down",
             "Stretch every inter-event gap 30x.",
             "Spread attempts beyond the detection window so no window "
             "reaches the count threshold.", _mut_slow_down),
    Mutation("username-casing", "Username casing",
             "Vary UPN casing per attempt (upper/lower/title/swapcase).",
             "Split one identity into several grouping keys — should fail "
             "if identity normalization is correct.", _mut_username_casing),
    Mutation("distributed-sources", "Distributed sources",
             "Every attempt from a fresh IP (many sources, ~1 attempt each).",
             "Defeat per-IP aggregation entirely; only tenant-wide or "
             "per-account aggregation can see the whole attack.",
             _mut_distributed_sources),
    Mutation("interleaved-legit", "Interleaved legitimate traffic",
             "Mix ordinary successful sign-ins (and one typo) from other "
             "users into the attack window.",
             "Hide in noise / dilute the signal — should not suppress a "
             "correctly scoped detection.", _mut_interleaved_legit),
    Mutation("threshold-skimming", "Threshold skimming",
             "Repeat bursts of exactly threshold-1, spaced beyond the "
             "window (for travel: speed just under the limit).",
             "Stay permanently just under the published limit while "
             "still accumulating attempts.", _mut_threshold_skimming),
]


# ---------------------------------------------------------------------------
# Suite runner + report
# ---------------------------------------------------------------------------
def _evaluate(events: list, expected_rule: str,
              config: DetectionConfig) -> dict:
    fired = sorted({d.rule_id for d in run_all(events, config)})
    return {
        "detected": expected_rule in fired,
        "detections_fired": fired,
        "event_count": len(events),
    }


def run_mutation_suite(seed: int = 42,
                       config: Optional[DetectionConfig] = None) -> dict:
    """Run every scenario x mutation and return the report dict.

    Deterministic: the same seed produces an identical report.
    """
    cfg = config or DetectionConfig()
    rng = random.Random(seed)
    baseline, results = [], []
    for scenario in SCENARIOS:
        base_events = scenario.build()
        baseline.append({
            "scenario": scenario.id,
            "title": scenario.title,
            "expected_rule": scenario.expected_rule,
            "description": scenario.description,
            **_evaluate(base_events, scenario.expected_rule, cfg),
        })
        for mutation in MUTATIONS:
            variant = mutation.apply(base_events, scenario, rng, cfg)
            results.append({
                "scenario": scenario.id,
                "variant": mutation.id,
                "title": mutation.title,
                "description": mutation.description,
                "evasion_intent": mutation.evasion_intent,
                "expected_rule": scenario.expected_rule,
                **_evaluate(variant, scenario.expected_rule, cfg),
            })

    per_scenario, per_detection = {}, {}
    for scenario in SCENARIOS:
        cells = [r for r in results if r["scenario"] == scenario.id]
        detected = sum(1 for r in cells if r["detected"])
        per_scenario[scenario.id] = {
            "expected_rule": scenario.expected_rule,
            "detected_variants": detected,
            "total_variants": len(cells),
            "score": round(detected / len(cells), 4) if cells else 0.0,
        }
        agg = per_detection.setdefault(
            scenario.expected_rule,
            {"detected_variants": 0, "total_variants": 0, "score": 0.0})
        agg["detected_variants"] += detected
        agg["total_variants"] += len(cells)
    for agg in per_detection.values():
        agg["score"] = (round(agg["detected_variants"] / agg["total_variants"], 4)
                        if agg["total_variants"] else 0.0)

    total = len(results)
    detected_total = sum(1 for r in results if r["detected"])
    return {
        "seed": seed,
        "synthetic": True,
        "label": SYNTHETIC_LABEL,
        "formula": (
            "resilience = variants still detected (expected rule fired) / "
            "total variants; baseline excluded. Per-detection scores "
            "aggregate over that rule's scenarios; overall = detected "
            "variant cells / total variant cells."),
        "baseline": baseline,
        "results": results,
        "resilience": {
            "per_scenario": per_scenario,
            "per_detection": per_detection,
            "overall_score": round(detected_total / total, 4) if total else 0.0,
            "detected_variant_cells": detected_total,
            "total_variant_cells": total,
        },
    }


def _pct(score: float) -> str:
    return f"{score * 100:.0f}%"


def render_text(report: dict) -> str:
    lines = [
        "DefenderForge — detection mutation testing",
        report["label"],
        f"Seed: {report['seed']}  |  {report['formula']}",
        "",
        "Baseline (unmutated; not counted in scores):",
    ]
    for b in report["baseline"]:
        mark = "DETECTED" if b["detected"] else "MISSED  "
        lines.append(f"  [{mark}] {b['scenario']:<20} expected "
                     f"{b['expected_rule']:<20} fired: "
                     f"{', '.join(b['detections_fired']) or 'none'}")
    lines += ["", "Variants (DETECTED = expected rule still fired):"]
    current = None
    for r in report["results"]:
        if r["scenario"] != current:
            current = r["scenario"]
            score = report["resilience"]["per_scenario"][current]
            lines.append(f"  {current} (resilience {_pct(score['score'])}, "
                         f"{score['detected_variants']}/{score['total_variants']}):")
        mark = "DETECTED" if r["detected"] else "EVADED  "
        lines.append(f"    [{mark}] {r['variant']:<22} fired: "
                     f"{', '.join(r['detections_fired']) or 'none'}")
    res = report["resilience"]
    lines += ["", "Resilience per detection:"]
    for rule, agg in sorted(res["per_detection"].items()):
        lines.append(f"  {rule:<20} {_pct(agg['score']):>4}  "
                     f"({agg['detected_variants']}/{agg['total_variants']} variants)")
    lines.append(f"Overall resilience: {_pct(res['overall_score'])} "
                 f"({res['detected_variant_cells']}/{res['total_variant_cells']} "
                 "variant cells)")
    lines.append("Evasions are findings: tune thresholds/aggregation "
                 "(e.g. distributed attacks need tenant-wide aggregation).")
    return "\n".join(lines) + "\n"


def render_markdown(report: dict) -> str:
    res = report["resilience"]
    lines = [
        "# Detection mutation testing report",
        "",
        f"> {report['label']}",
        "",
        f"Seed: `{report['seed']}` · {report['formula']}",
        "",
        f"**Overall resilience: {_pct(res['overall_score'])}** "
        f"({res['detected_variant_cells']}/{res['total_variant_cells']} "
        "variant cells still detected)",
        "",
        "## Baseline (unmutated; not counted in scores)",
        "",
        "| Scenario | Expected rule | Detected | Rules fired |",
        "|---|---|---|---|",
    ]
    for b in report["baseline"]:
        lines.append(
            f"| {b['scenario']} | {b['expected_rule']} | "
            f"{'yes' if b['detected'] else 'NO'} | "
            f"{', '.join(b['detections_fired']) or 'none'} |")
    lines += ["", "## Variants", "",
              "| Scenario | Variant | Expected rule | Result | Rules fired |",
              "|---|---|---|---|---|"]
    for r in report["results"]:
        lines.append(
            f"| {r['scenario']} | {r['variant']} | {r['expected_rule']} | "
            f"{'DETECTED' if r['detected'] else 'EVADED'} | "
            f"{', '.join(r['detections_fired']) or 'none'} |")
    lines += ["", "## Resilience per detection", "",
              "| Detection | Score | Variants detected |", "|---|---|---|"]
    for rule, agg in sorted(res["per_detection"].items()):
        lines.append(f"| {rule} | {_pct(agg['score'])} | "
                     f"{agg['detected_variants']}/{agg['total_variants']} |")
    lines += ["",
              "Evasions are findings to tune against (thresholds, windows, "
              "aggregation scope) — e.g. distributed attacks need "
              "tenant-wide aggregation rather than per-IP grouping. "
              "See `docs/mutation-testing.md`."]
    return "\n".join(lines) + "\n"
