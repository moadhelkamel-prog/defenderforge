# Detection-as-Code

DefenderForge's flagship idea: **write each detection once, deploy it
everywhere.** A single declarative JSON spec per detection is the source of
truth, and a small stdlib-only compiler (`defenderforge/compiler.py`)
deterministically generates the three artifacts a detection engineer
normally maintains by hand — and lets drift between:

| Output | Path | Consumer |
| --- | --- | --- |
| Sentinel KQL | `detections/kql/<id>.kql` | Microsoft Sentinel analytic rules |
| Sigma YAML | `sigma/generated/<id>.yml` | Sigma pipelines / other SIEMs |
| Python engine config | `defenderforge/generated_rules.json` | the DefenderForge Python engine (`load_compiled_config()` → `DetectionConfig`) |

The hand-curated queries in `detections/*.kql` and hand-written Sigma in
`sigma/*.yml` are untouched; generated artifacts live in their own
subdirectories and carry a `GENERATED from detections/specs/<id>.json — do
not edit manually` header.

```bash
python -m defenderforge compile           # regenerate all artifacts
python -m defenderforge compile --check   # CI drift gate (exit 1 on drift)
python -m defenderforge cost --events-per-day 50000
python -m defenderforge coverage
```

## Spec schema (`detections/specs/<id>.json`)

One spec per Python detection (8 today). Thresholds and windows match the
`DetectionConfig` defaults in `defenderforge/detections.py` exactly — a
test enforces it, and the compiled Python config is asserted equal to
`DetectionConfig()`.

| Field | Meaning |
| --- | --- |
| `id` | Kebab-case rule id; must match the file name and the Python `rule_id` |
| `title`, `description` | Human-readable name and what it detects |
| `severity` | `critical` \| `high` \| `medium` \| `low` (Sigma `level`, KQL `Severity`) |
| `mitre` | `{tactic, tactic_id (TAxxxx), technique_id (Txxxx[.xxx]), technique}` |
| `source` | `{table: "SigninLogs", python_source: "entra_signins"}` |
| `filters` | List of `{field, operator, value}`; operators `eq ne in not_in gt gte lt lte`; fields are `SigninLogs` column names |
| `grouping` | Columns the aggregation groups by (e.g. `["IPAddress"]`) |
| `aggregation` | `{type, threshold, window_minutes, distinct_field?, extra?, config_keys?}` — see below |
| `evidence` | Columns projected as evidence in generated output |
| `false_positives` | Tuning notes, carried into KQL/Sigma headers |

Aggregation types:

- `count` — events per grouping within `window_minutes` ≥ `threshold`
  (threshold `1` + `window_minutes: null` = single-event rule).
  `extra.requires_success_after: true` templates the
  failures-then-success join (success-after-failures).
- `distinct_count` — distinct values of `distinct_field` per grouping
  (password spray: distinct users per IP; `extra.max_per_user` caps the
  per-user count so brute-force-shaped bursts don't count as spray).
- `token_multi_ip` — distinct IPs per session/token (token replay).
- `geo_speed` — consecutive successful sign-ins whose implied speed exceeds
  `threshold` km/h over more than `extra.min_distance_km` (impossible travel).

`aggregation.config_keys` maps spec values onto `DetectionConfig` field
names (e.g. `"threshold": "mfa_fatigue_count"`), which is how the compiled
Python config stays provably equivalent to the engine defaults.

## Compiler outputs

**KQL** — production-style Sentinel query: `let Threshold/WindowMinutes`
from the spec, filters translated to `where` clauses, `summarize … by
grouping, bin(TimeGenerated, Window)`, then a normalised projection
(`TimeGenerated, Account, IPAddress, EventCount, Threshold, WindowMinutes,
RuleId, Severity, MitreTactic, MitreTechniqueId, MitreTechnique,
Description`) so every generated rule returns the same shape.

**Sigma** — valid Sigma YAML: deterministic UUIDv5 from the rule id,
`status: experimental`, `logsource: azure/signinlogs`, selection/filter
from the spec filters, aggregation condition with threshold and timeframe
(e.g. `(selection and not filter) | count(userPrincipalName) by ipAddress
>= 5`), `level` from severity, `attack.<tactic>` + `attack.txxxx` tags.

**Python** — `generated_rules.json` with per-rule severity/MITRE/aggregation
plus a merged `detection_config`; `compiler.load_compiled_config()` loads
it as a `DetectionConfig`. The engine itself was not refactored — tests
prove equivalence (compiled config == defaults, and threshold−1 vs
threshold boundary behaviour for spray / brute-force / MFA fatigue).

Output is deterministic (sorted keys, stable formatting, UUIDv5), so
golden tests and the drift gate are meaningful.

## Drift CI gate

`.github/workflows/ci.yml` runs `python -m defenderforge compile --check`
before the test suite. It regenerates every artifact in memory and exits
non-zero, listing the drifted files, if the committed KQL/Sigma/Python
config (or the `docs/coverage.json` badge) no longer match the specs.
Hand-editing a generated file therefore fails CI — edit the spec instead.

## Adding a detection

1. Write `detections/specs/<new-id>.json` following the schema above
   (validation errors name the file and field).
2. Add the Python rule in `defenderforge/detections.py` with matching
   `DetectionConfig` thresholds, and map them in `aggregation.config_keys`.
3. Run `python -m defenderforge compile` — KQL, Sigma, Python config and
   the coverage badge are generated.
4. Run the tests: `python3 -m unittest discover -s tests`. Spec schema,
   KQL/Sigma golden checks, equivalence and coverage are covered
   generically; add a threshold-boundary test for the new rule.
5. Commit spec + generated artifacts together; CI's `--check` gate keeps
   them in sync from then on.

## Sentinel cost estimator

`defenderforge/cost.py` (CLI: `defenderforge cost`) estimates ingestion
volume and monthly cost from events/day and average event size. Default
price **assumptions** (pay-as-you-go, as of writing, editable via
`--price-per-gb`): Log Analytics ~$2.76/GB + Sentinel ~$2.46/GB ingested,
first 90 days of interactive retention included, ~$0.10/GB-month beyond
that. Every output is labelled **ESTIMATE — not a quote**; real bills vary
by region, commitment tiers, free/discounted data types and agreements.
The dashboard shows the same estimate at demo volume.

## MITRE coverage score

`defenderforge/coverage.py` (CLI: `defenderforge coverage`) computes
tactic coverage over the 14 MITRE ATT&CK Enterprise tactics from the real
registry: the 8 specs plus the `// MITRE ATT&CK:` headers of the 12
curated `detections/*.kql` queries. Current score: **8/14 tactics (57%)**,
also published as a shields.io endpoint badge in `docs/coverage.json`
(regenerated by `compile`). It is a breadth indicator for a lab toolkit —
one identity detection in a tactic is not production coverage of it.

## Honest limits

- **Generated KQL needs tenant validation.** Column availability varies by
  licence/connector (e.g. risk fields need Entra ID P2; `SessionId` is not
  always populated). Treat generated queries as reviewed starting points,
  tune thresholds against your baseline, and test in Log Analytics before
  enabling analytic rules.
- **Complex logic is templated, not expressed.** Impossible-travel geo
  maths and success-after-failures sequencing are compiler templates keyed
  by aggregation type; the spec cannot express arbitrary joins or
  correlations. Sigma likewise cannot express geo-speed — the generated
  impossible-travel Sigma rule is the input selection for a correlation
  rule, and says so in a comment.
- **Binning vs sliding windows.** Generated KQL aggregates in fixed
  `bin()` windows; the Python engine uses sliding windows. A burst split
  across a bin boundary can fire in Python and not in KQL (and vice versa
  for Sigma timeframes). Thresholds match; window semantics differ
  slightly by platform.
- **Cost and coverage are indicators**, built from stated assumptions and
  header metadata — not billing quotes or a coverage guarantee.
