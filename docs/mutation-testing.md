# Detection mutation testing

> **Synthetic lab measurement.** Every scenario uses invented users
> (`@contoso.example`) and RFC 5737 documentation IPs, generated
> deterministically from a seed. Resilience scores describe how this
> engine's thresholds and grouping behave against the six named
> variants below — they are **not** a measure of real-world detection
> efficacy, and a high score here does not mean a production tenant is
> covered.

## Concept

Software mutation testing mutates a program (flip a comparison, delete a
line) and checks whether the test suite notices; a mutation that
survives points at a weak test. Detection mutation testing applies the
same idea one level up: mutate the *attack* the way an adversary who
knows (or guesses) the rule would adapt it, then check whether the
detection still fires. A variant that evades is not a failed experiment
— it is a finding that tells you exactly which assumption to tune:
threshold, window, or aggregation scope.

## Baseline scenarios

Each baseline is constructed so exactly its expected rule fires:

| Scenario | Expected rule | Shape |
|---|---|---|
| `brute-force-burst` | `brute-force` | 12 failures, one account + one IP, 12 minutes |
| `password-spray` | `password-spray` | One IP, 10 distinct users × 2 failures, 20 minutes |
| `mfa-fatigue` | `mfa-fatigue` | 6 MFA push denials for one account, 6 minutes |
| `impossible-travel` | `impossible-travel` | Casablanca → Paris successes 30 minutes apart |

## Variants

| Variant | Mutation | Evasion intent |
|---|---|---|
| `ip-rotation` | Rotate source IP every 2 attempts (small reused pool) | Break per-IP / per user+IP grouping while staying fast |
| `slow-down` | Stretch every inter-event gap 30× | Spread attempts beyond the detection window |
| `username-casing` | Vary UPN casing per attempt (upper/lower/title/swapcase) | Split one identity into several grouping keys — should fail if normalization is correct |
| `distributed-sources` | Fresh IP per attempt (many sources, ~1 attempt each) | Defeat per-IP aggregation entirely |
| `interleaved-legit` | Mix ordinary legitimate sign-ins from other users into the window | Hide in noise / dilute the signal |
| `threshold-skimming` | Repeat bursts of exactly threshold−1, spaced beyond the window (travel: speed just under the limit) | Stay permanently just under the limit while accumulating attempts |

The seed (`random.Random(seed)`) only makes cosmetic choices — which
pool IPs, which casing offset, which legitimate users — that cannot
change whether the expected rule fires. The same seed reproduces the
identical report; scores are stable across seeds.

## How to run

```bash
defenderforge mutate                     # text report, seed 42
defenderforge mutate --seed 7 --format json
defenderforge mutate --format md --out mutation-report.md
```

The dashboard also shows a mutation-resilience card (overall score +
per-rule bars) computed from a cached default-seed run, labelled as a
synthetic lab measurement.

## Interpreting scores

```
resilience = variants still detected / total variants
```

"Detected" means the scenario's **expected** rule fired; other rules
that fired are listed in the report but do not count. The unmutated
baseline is reported separately and excluded from the score. The
per-detection score aggregates the same fraction over that rule's
scenarios; the overall score is detected variant cells / total variant
cells.

Current default-seed result (seed 42): **overall 67% (16/24)** (pre-audit baseline was 50%, 12/24; distributed aggregation fixed rotation/distribution evasions) —
`brute-force` 33% (2/6), `password-spray` 33% (2/6), `mfa-fatigue`
67% (4/6), `impossible-travel` 67% (4/6). Read the pattern, not just
the number:

- **Per-IP rules are the fragile ones.** IP rotation and distributed
  sources defeat `brute-force` and `password-spray` because both group
  by source IP. `mfa-fatigue` groups by account, so source games do
  not help the attacker — aggregation scope, not threshold height, is
  what decides this.
- **Every windowed rule loses to patience.** `slow-down` and
  `threshold-skimming` evade all four scenarios. That is inherent to
  fixed count-in-window thresholds; the mitigations are longer
  lookback windows, cumulative/low-and-slow analytics, and
  account-level risk accumulation rather than ever-lower thresholds
  (which buy false positives).
- **Casing and noise should never work — and now don't.** The first
  run of this suite caught a real bug: grouping keys used the raw UPN,
  so varying casing split one account into several groups and evaded
  `brute-force`, `mfa-fatigue`, and `impossible-travel`. The engine now
  normalizes identity (`strip().lower()`) before grouping, since Entra
  ID UPNs are case-insensitive, and the variant is detected everywhere.
  Interleaved legitimate traffic likewise does not suppress any rule,
  which confirms the rules are scoped to the attacking identity/IP.

## Honest limits

- **Synthetic lab measurement, not efficacy.** Six hand-written
  variants against four hand-written scenarios cannot estimate how
  often real attacks are caught. Real adversaries combine techniques,
  use residential proxies, valid credentials, and token theft — none
  of which this suite models.
- **Evasion here ≠ undetectable in production.** A distributed spray
  that beats per-IP grouping is exactly what tenant-wide aggregation,
  Entra ID Protection risk signals, and Conditional Access are for.
  The suite's job is to name the aggregation gap, e.g. "distributed
  attacks need tenant-wide aggregation", not to declare the detection
  useless.
- **Scores are relative, not absolute.** 67% means "two thirds of these
  named adaptations still trip the expected rule", useful for
  comparing tuning changes (did raising the window help? did per-account
  aggregation close the rotation hole?) — not a grade.
- Only the four scenarios above are mutated; `legacy-auth`,
  `risky-signin`, `token-replay`, and `success-after-failures` are not
  yet covered by the suite.
