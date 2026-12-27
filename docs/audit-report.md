# DefenderForge — Audit Report

> **Purpose.** This report is a critical, honest review of DefenderForge as it
> stands. It is written so the owner can fix weaknesses before a jury,
> recruiter, or reviewer finds them. It does not add new features and it does
> not repeat marketing claims. Where a number appears, it is a measured lab
> number with its context. Where something was not tested, this report says so.

> **Scope and method.** Reviewed: `README.md`, `docs/architecture.md`,
> `docs/detections.md`, `docs/detection-as-code.md`,
> `docs/mutation-testing.md`, `docs/interview-guide.md`,
> `defenderforge/detections.py`, and `defenderforge/compiler.py`.
> Verified by running the code (2026-12-27): **215 tests pass**; the demo
> analyses **42 synthetic events**. DefenderForge is a Microsoft
> identity-security detection-engineering **lab** using synthetic data. It has
> **not been deployed to a real Azure tenant**, and the Bicep, Terraform, KQL,
> and PowerShell artifacts were **not compiled or executed** in the review
> environment. Anything about those artifacts below is therefore a reading of
> the source and documentation, not a deployment result.

---

## 1. Executive summary

DefenderForge is a coherent, unusually honest lab project: eight Entra ID
sign-in detection rules in Python, the same identity detections expressed as
Sentinel KQL and Sigma through a Detection-as-Code compiler, a curated pack of
12 KQL queries, Bicep and Terraform platform code, Azure Policy definitions, a
Logic Apps SOAR playbook, read-only PowerShell Graph scripts, and a local
dashboard.

Its strengths are real and verifiable: a working, tested Python engine
(215 tests), configurable thresholds, MITRE ATT&CK mapping on every detection,
deterministic synthetic data, a CI drift gate design for generated artifacts,
and mutation testing that measures how rules degrade under attacker
adaptation instead of only showing the happy path.

Its weaknesses are equally specific:

1. **Nothing cloud-side is proven.** Bicep, Terraform, KQL, Azure Policy,
   Logic Apps, and PowerShell have not been compiled, validated against a
   tenant, or executed. They are production-*style* artifacts, not
   production-*proven* ones. Every claim must keep that distinction.
2. **"Equivalent" is overstated.** The compiler generates KQL, Sigma, and a
   Python config from one spec, and thresholds match. But window semantics,
   sequencing, severity conditions, and geo maths differ by platform (the
   project's own `docs/detection-as-code.md` admits this). The README phrase
   "three equivalent artifacts" is stronger than the evidence.
3. **Counts are easy to misread.** 8 rules produced 9 detection events in the
   demo because one rule fired twice. Rules, detection events, and incidents
   are three different things (Section 3). The demo count and at least one
   severity label are inconsistent between code and documentation
   (Section 7).
4. **Half of the tested attack variants evade.** Mutation resilience is
   **12/24 = 50%** as a pre-fix measured baseline (Section 5). That is a
   useful finding, not a failure — but it must be presented as a finding,
   with the aggregation-scope explanation, not hidden.
5. **Coverage numbers are breadth indicators.** MITRE coverage of
   **8/14 tactics = 57%** counts tactics touched by specs plus curated KQL
   headers. One detection in a tactic is not production coverage of that
   tactic.

No critical exploitable vulnerability was verified in the reviewed Python
code. The most serious risks are **credibility risks** (claims a jury can
falsify in minutes) and **exposure risk** if the unauthenticated dashboard is
ever reachable beyond localhost.

---

## 2. What was verified vs. what was not

| Claim | Status | Evidence |
|---|---|---|
| Python engine runs; 215 tests pass | **Verified** | Test suite run 2026-12-27 |
| Demo analyses 42 synthetic events | **Verified** | Demo run 2026-12-27 |
| 8 Python detection rules exist | **Verified** | `ALL_RULES` / `RULE_IDS` in `detections.py` |
| `risky-signin` implemented and displayed | **Verified** | High/medium risk + success + not remediated/dismissed; severity critical (high risk) / high (medium risk) |
| Demo produced 9 detection events | **Verified (pre-fix)** | `legacy-auth` fired per event: one success + one failure 10 minutes apart = 2 rows |
| Mutation resilience 12/24 = 50% | **Verified (pre-fix baseline)** | brute-force 2/6, password-spray 2/6, mfa-fatigue 4/6, impossible-travel 4/6 |
| MITRE breadth 8/14 tactics = 57% | **Verified as computed** | From 8 specs + headers of 12 curated KQL queries; breadth indicator only |
| Bicep / Terraform deploy correctly | **Not verified** | Not compiled or applied; no tenant |
| KQL queries run in Sentinel | **Not verified** | Not executed against Log Analytics |
| PowerShell Graph scripts work | **Not verified** | Not executed against Microsoft Graph |
| Azure Policy / Logic Apps behave as described | **Not verified** | Not deployed, even in audit mode |
| CI / CodeQL / Dependabot currently green | **Not verified here** | Badges exist; live status not checked in this audit |
| Detection quality on real attacks | **Not measured** | Synthetic data only; no false-positive rate exists |

**Rule for every future claim:** if it is in the "not verified" half, say
"written to production conventions, not yet validated in a tenant" — never
"deployed", "production-ready", or "proven".

---

## 3. Rules vs. detection events vs. incidents

Confusing these three is the single easiest way to lose credibility in a
defense, because the demo numbers look contradictory until they are separated.

- **Rule (detection logic).** A definition: "alert when X happens."
  DefenderForge has **8 Python rules**: `impossible-travel`, `mfa-fatigue`,
  `password-spray`, `brute-force`, `legacy-auth`, `risky-signin`,
  `token-replay`, `success-after-failures`. A rule is code, not an alert.
- **Detection event (finding / alert row).** One firing of one rule against
  one cluster of sign-in events. One rule can fire zero, one, or many times
  on the same dataset. The demo's 42 sign-in events produced **9 detection
  events from 8 rules** (pre-fix) because `legacy-auth` fired once per
  matching sign-in: a legacy-auth success and a legacy-auth failure for the
  same user, 10 minutes apart, became two rows — which also looked like
  duplicate labeling in the dashboard screenshot. Aggregating `legacy-auth`
  per user/client/IP window (fix in progress) makes the demo produce
  **8 detection events, one per rule**. That "one per rule" is a property of
  this curated demo dataset, **not** a general guarantee: on real data,
  several rules will fire many times and others not at all.
- **Incident.** An analyst-facing case that groups related detection events
  (same user, same IP, close in time), deduplicates repeats, and carries a
  timeline and a response status. In Microsoft Sentinel, analytic rules
  create alerts and Sentinel groups them into incidents. DefenderForge has
  local incident grouping with dedup/suppression, but the demo headline
  number counts **detection events, not incidents**. Never say "9 incidents"
  or "8 incidents" about the demo.

Worked example from the demo (pre-fix): 42 sign-in events → 8 rules evaluated
→ 9 detection events (legacy-auth ×2, every other rule ×1) → incidents would
be fewer still after grouping by user/IP. Each arrow reduces or reshapes the
count; each number answers a different question.

A related subtlety in `detections.py`: rules differ in how many events they
emit per attack. `brute-force`, `password-spray`, and `mfa-fatigue` emit one
detection per non-overlapping window cluster; `token-replay` emits at most
one per session; `impossible-travel` emits one per qualifying consecutive
pair; `legacy-auth` and `risky-signin` emit one per matching sign-in
(pre-fix for legacy-auth); `success-after-failures` emits one per qualifying
success, with no deduplication, so two successes after one failure burst
produce two detections. This inconsistency is defensible per rule, but it
must be explainable, and it means detection-event counts are not comparable
across rules without knowing each rule's emission policy.

---

## 4. Critical findings

"critical" here means: fix before presenting, because a jury or reviewer can
falsify the claim quickly, or because real harm follows if the artifact is
used as-is. No critical *exploitable code vulnerability* was verified in the
reviewed Python.

### C1. Undeployed artifacts must never be described as deployed or proven

The README is mostly careful ("not been deployed to a real tenant"), but
phrases like "12 Sentinel KQL analytics rules", "production-style", the
architecture diagram showing Log Analytics → Sentinel → SOAR as a live flow,
and "walks the whole Microsoft security stack" invite a reader to assume a
working tenant deployment. There is none. Bicep/Terraform were not compiled
(`az bicep build`, `terraform validate` not run in the review environment),
KQL was not executed, PowerShell was not run against Graph, Policy was never
assigned even in audit mode, and the Logic Apps playbook was never triggered.
Syntax errors, wrong column names, missing permissions, or licence gaps
(e.g. risk fields need Entra ID P2; `SessionId` is not always populated)
would only surface at deployment time.

**Fix:** keep the honest-scope banner; add "not compiled/executed" precision
where artifacts are listed; before any defense, either validate what can be
validated offline (Bicep build, Terraform validate/fmt, Sigma conversion,
KQL syntax check where tooling allows) or be ready to say exactly which
validation step comes first in a tenant and why.

### C2. "Three equivalent artifacts" overclaims compiler equivalence

The compiler proves **threshold equivalence**: spec thresholds/windows match
`DetectionConfig` defaults, the compiled Python config equals the defaults,
and boundary tests (threshold−1 vs threshold) pass for spray, brute-force,
and MFA fatigue. It does not prove **semantic equivalence**:

- Generated KQL uses fixed `bin()` windows; Python uses sliding windows. A
  burst split across a bin boundary can fire in Python and not in KQL.
- Sigma cannot express geo-speed; the generated impossible-travel Sigma rule
  is only an input selection for a correlation rule (documented in the file).
- Sigma aggregation for `success-after-failures` counts failures; the
  "then a success" sequencing that defines the Python rule is not expressed
  in the generated Sigma condition.
- Conditional severities (legacy-auth medium/low by success;
  risky-signin critical/high by risk level) collapse to one spec severity in
  generated KQL/Sigma.
- Impossible-travel edge case: simultaneous sign-ins in two places
  (zero elapsed time) alert in Python (speed is `None`, and the code alerts
  unless a computed speed is plausible) but are excluded in generated KQL
  (`ElapsedHours > 0`).
- The Python rule logic itself is hand-written separately; only its
  thresholds come from the spec. A logic change in `detections.py` that
  keeps thresholds identical produces no drift and no test failure.

`docs/detection-as-code.md` already states most of this honestly. The README
headline ("generates three equivalent artifacts — no drift") contradicts it.

**Fix:** change the claim to "one spec generates three aligned artifacts with
tested threshold equivalence; window and sequencing semantics differ by
platform (documented)". That sentence survives jury questioning; the current
one does not.

### C3. Dashboard has no authentication

Documented in README and architecture docs: no auth in v1, localhost/trusted
network only. That is acceptable for a local lab and unacceptable anywhere
else: anyone who can reach the port can read detections, user names, IPs, and
incident data. The risk is not the current default; it is a future user (or
the owner, demoing on a shared network) exposing it.

**Fix:** bind to localhost by default (verify), print a startup warning,
never demo it on a public interface, and keep "authentication + RBAC" on the
roadmap as the first productionisation step. In a defense, state the limit
before being asked.

---

## 5. High findings

### H1. Mutation resilience is 50% — present it as a measured finding

Pre-fix measured baseline (seed 42, synthetic): **overall 12/24 = 50%**;
brute-force 2/6 (33%), password-spray 2/6 (33%), mfa-fatigue 4/6 (67%),
impossible-travel 4/6 (67%). Interpretation, already well documented in
`docs/mutation-testing.md`:

- Per-IP grouping is fragile: IP rotation and distributed sources defeat
  brute-force and password-spray. Aggregation scope, not threshold height,
  decides this.
- Every count-in-window rule loses to patience: slow-down (30× gaps) and
  threshold-skimming (bursts of threshold−1) evade all four scenarios.
- Username-casing and interleaved-legit variants are detected everywhere;
  the casing variant originally caught a real bug (raw UPN grouping keys),
  now fixed by normalising identity with `strip().lower()`.

A fix is in progress: distributed/per-user aggregation, which may improve
brute-force and spray resilience. **Post-fix numbers must be read from the
README/CHANGELOG after that change lands and the suite is re-run** — do not
quote an improved percentage from memory or expectation. Also note the
trade-off to test when it lands: wider aggregation (per-user across IPs,
tenant-wide) catches distributed attacks but raises false-positive risk from
shared NAT, corporate egress, and many users failing independently at once.
The mutation suite should gain a "legitimate distributed failures" negative
scenario so the fix is measured on both sides.

Scope limit: only 4 of 8 rules are mutation-tested. `legacy-auth`,
`risky-signin`, `token-replay`, and `success-after-failures` have no
resilience score; do not imply the 50% covers them.

### H2. No false-positive measurement exists

Thresholds are plausible lab values (e.g. ≥8 failures/user+IP/15 min;
≥5 distinct users/IP/30 min with ≤3 failures each; >500 km and >900 km/h),
and each rule documents expected false positives (VPN exits, shared NAT,
forgotten passwords). But synthetic data contains no realistic legitimate
traffic baseline, so there is no measured false-positive rate, precision, or
alert-volume estimate. In production, tuning against a tenant baseline is
most of the work.

**Fix:** say so plainly; describe the tuning procedure (report-only /
audit mode, baseline period, allowlists, severity graduation) instead of
claiming accuracy.

### H3. Token-replay rests on a synthetic stand-in field

The rule groups by `session_id`/`tokenId` and alerts when one session appears
from ≥2 IPs within 60 minutes. Real Entra ID sign-in logs do not reliably
expose a token identifier for this correlation; production token-theft
detection leans on Conditional Access, token binding, Continuous Access
Evaluation, and Entra ID Protection signals. The README discloses this.
Keep disclosing it, and be ready to explain what the real signal would be.
Also note the rule emits at most once per session and attributes the finding
to the last event's user even if the session spans multiple users (evidence
lists all users) — a lab simplification to be able to explain.

### H4. MITRE coverage 57% is breadth, not coverage

8/14 tactics = 57% is computed from the 8 identity specs plus `// MITRE
ATT&CK:` headers of the 12 curated KQL queries. The Python engine itself
touches only two tactics (Initial Access TA0001, Credential Access TA0006);
the rest comes from curated KQL that has never run. One query mentioning a
tactic is not detection coverage of that tactic, and header metadata can
drift from query logic without any test failing.

**Fix:** always say "breadth indicator across specs and curated KQL headers"
in the same breath as 57%. Consider a test that at least checks every
curated KQL header parses and names a valid tactic/technique ID.

### H5. Cost estimator numbers are dated assumptions

Default prices (Log Analytics ~$2.76/GB, Sentinel ~$2.46/GB, retention
~$0.10/GB-month) are labelled estimates, which is good, but "as of writing"
has no date or region, and real pricing varies by region, tier, and
agreement. Date-stamp the assumptions and re-check before quoting them in a
defense.

---

## 6. Medium findings

### M1. Heuristic breadth in `mfa-fatigue` and `legacy-auth`

- `_is_mfa_failure` treats any failure whose authentication detail text
  contains "denied" **or "push"** as an MFA failure. "push" alone is broad;
  error codes 50074/50076/500121 are the precise signal. On real data this
  could over-count. Tighten to denied/timeout semantics or document why
  "push" is included.
- `LEGACY_CLIENT_APPS` includes `"other clients"`, a catch-all that can
  include non-legacy clients. It raises recall and false positives together.
  Document or remove.
- `risky-signin` alerts per event with no aggregation or suppression; a user
  with many medium-risk successes generates many rows. Same emission-policy
  question as legacy-auth.

### M2. Silent data dropping and grouping edge cases

- `_sorted` silently drops events with no `created_at`. A malformed export
  could lose events with no warning or count. Log or report dropped events.
- `brute-force` groups by `(user, ip)` where `ip` may be empty/`None`;
  unrelated failures with missing IPs group together and can combine into a
  false burst. `password-spray` correctly requires an IP; brute-force
  should decide explicitly.
- `success-after-failures` counts any prior failures for the user (any IP,
  any error type, including MFA denials) and re-alerts on every qualifying
  success. Defensible, but explainable only if stated.
- `impossible-travel` compares only consecutive successful sign-ins with
  location; a missing-location sign-in in between is invisible to the rule,
  and VPN/mobile-NAT false positives are expected (documented).

### M3. Compiler validation gaps

- `validate_spec` checks structure and ID formats, but not: tactic name vs
  tactic ID consistency, `config_keys` pointing at real `DetectionConfig`
  fields, duplicate thresholds across specs writing the same config key, or
  filter fields existing in SigninLogs. A wrong-but-well-formed spec passes.
- `load_compiled_config` silently ignores unknown keys, so a renamed config
  field degrades to defaults without an error.
- Sigma field mapping is a small hand table with a lower-first-letter
  fallback; unmapped fields may not match a real Sigma backend's field
  names. Generated Sigma is `status: experimental` — keep that label.
- Generated KQL hardcodes `let Lookback = 1d;` and emits a query, not a
  deployable Sentinel analytic rule (no schedule, entity mapping, incident
  grouping, or suppression settings). "KQL pack" is accurate; "analytics
  rules" implies deployment metadata that does not exist yet (roadmap item).
- `compiler.py` itself does not render `docs/coverage.json`; the
  detection-as-code doc says the drift gate covers it, so that logic must
  live in the CLI layer. Verify the gate really fails when the badge is
  stale, and that docs and code agree on where it happens.

### M4. Test suite: strong count, unknown depth in places

215 passing tests is a genuine strength. Still: test count is not coverage
percentage (none quoted — good, do not invent one); boundary equivalence
tests cover 3 of 8 rules explicitly; mutation testing covers 4 of 8 rules;
and no test can validate KQL/Sigma/IaC semantics without the real platforms.
State which rules have boundary tests and which do not.

### M5. Plugin loader and IOC/import surfaces need a trust statement

The README advertises a plugin loader for custom detections and IOC file
matching. Loading third-party Python plugins is code execution by design.
That is fine for a local lab if stated: only load plugins you wrote or
reviewed. Add that sentence wherever plugins are documented; verify IOC
parsing treats input as data, never as code or query fragments.

### M6. Batch engine, not streaming

The Python engine is file/batch-based. Detection latency in production is
bounded by log ingestion and analytic-rule scheduling anyway, but
DefenderForge itself has no streaming path (Event Hub + Functions is a
roadmap item). Do not claim real-time detection.

---

## 7. Inconsistencies found in existing docs and code

These are concrete, checkable mismatches. Fix the document or the code —
whichever is wrong — and keep them in sync afterwards.

1. **Demo detection count.** README says "42 events, 9 detections" with
   severity split critical=2, high=4, medium=2, low=1. That was the pre-fix
   reality (legacy-auth ×2). Once legacy-auth aggregation lands, the demo
   should read 8 detection events and the severity split changes (the low
   legacy-auth failure row disappears into the aggregated finding). README,
   screenshots, dashboard card, and any slide must be regenerated together;
   a screenshot showing duplicate legacy-auth labeling must not survive.
2. **`success-after-failures` severity.** Code emits `severity="high"`.
   README table and `docs/detections.md` say **Critical**. The demo severity
   split (critical=2) only adds up if the code is right (token-replay +
   high-risk risky-signin) and the tables are wrong. Decide the intended
   severity, then align code, spec, tables, and generated artifacts.
3. **`risky-signin` severity and condition.** Code: critical for high risk,
   high for medium risk; requires success and risk state not in
   {remediated, dismissed}. README table says simply "High";
   `docs/detections.md` says "High" and "not remediated" (omits dismissed).
   Tables understate the implemented logic.
4. **`legacy-auth` severity.** Code: medium on success, low on failure.
   Both tables say only "Medium". After aggregation, define and document
   the aggregated severity rule (e.g. medium if any success in window).
5. **Token-replay MITRE tactic.** Code and README place T1550.001 under
   Credential Access (TA0006). In MITRE ATT&CK, T1550 Use Alternate
   Authentication Material belongs to Defense Evasion and Lateral Movement
   tactics. Either remap (and recompute coverage breadth) or document the
   deliberate lab mapping. A jury member who knows ATT&CK will spot this.
6. **Test count in interview guide.** "over a hundred automated tests" /
   "plus de cent tests" is true but stale next to the verified 215. Update
   both pitches to 215 (and keep them updated, or say "over two hundred").
7. **KQL/Sigma counts.** README variously implies 12 KQL rules (curated),
   8 generated KQL files, hand-written Sigma, and 8 generated Sigma rules,
   summarised as "Sigma 8+ rules" in the diagram. State the inventory
   explicitly: 12 curated KQL + 8 generated KQL; N hand-written Sigma + 8
   generated Sigma. "8+" invites the question you least want.
8. **Equivalence wording.** README "three equivalent artifacts — no drift"
   vs. `docs/detection-as-code.md` honest-limits section (binning vs
   sliding windows, templated logic, Sigma geo limit). The detailed doc is
   right; the README headline is not (see C2).
9. **Architecture diagram arrows.** PowerShell points *into* sign-in logs
   (scripts read Graph; they do not write logs), Sigma has no flow, and
   Bicep/Terraform dotted lines omit Sentinel and NSG. Minor, but diagrams
   are what juries read first.
10. **Coverage badge generation.** Docs say `compile` regenerates
    `docs/coverage.json` and the drift gate checks it; `compiler.py`
    `render_all`/`check_drift` do not include it. Confirm the CLI does, or
    correct the doc.
11. **MITRE table grouping.** README combines "Collection / Exfiltration"
    into one row and lists Execution via VM script extension, while the
    57% figure counts 8 distinct tactics. A reader cannot recount 8 from
    the table as printed. List tactics one per row with IDs.

---

## 8. What is missing

- **Tenant validation of any kind:** no Bicep build, Terraform validate/plan,
  KQL execution, Policy audit assignment, Logic Apps trigger test, or
  PowerShell run against Graph. Even a free/trial tenant smoke test, or
  offline validators, would close the largest evidence gap.
- **Licence and connector prerequisites** stated per artifact (Entra ID P1/P2
  for risk and Conditional Access signals, Sentinel connector setup,
  diagnostic settings, Graph permission consent). Partially in KQL headers;
  not consolidated.
- **False-positive / tuning evidence:** no baseline data, allowlist
  mechanism in the Python engine, or per-tenant tuning procedure beyond
  notes.
- **Detection coverage for 4 rules** in mutation testing and boundary
  equivalence tests (see H1, M4).
- **Conditional Access policy pack** (roadmap): the prevention counterpart
  to legacy-auth and risky-signin detections is described in prose, not
  shipped as reviewable JSON with report-only guidance.
- **Dashboard authentication/RBAC** (roadmap) and any statement of data
  retention/privacy handling for real sign-in data (UPNs, IPs are personal
  data; a production version needs a retention and access story).
- **Performance/scale data:** no event-volume benchmark. Do not claim the
  engine handles tenant-scale volume; SQLite and in-memory grouping are lab
  choices.
- **Incident response runbooks** per rule: what an analyst does in the
  first 15 minutes for each detection. Scenarios exist for three attacks;
  per-rule triage steps would complete the SOC story.
- **Sigma backend conversion test** (e.g. sigma-cli) and KQL syntax
  validation in CI, so generated artifacts are at least machine-checked
  beyond golden-file comparison.

---

## 9. Honest limitations (the short list to memorise)

1. Lab project, synthetic data (`@contoso.example`, RFC 5737 IPs); no real
   tenant, no real users, no measured detection efficacy.
2. Cloud artifacts written to production conventions but not compiled,
   deployed, or executed; validation steps and cost warnings are documented
   instead.
3. Python engine is batch/file-based, not real-time streaming.
4. Token-replay uses a synthetic session field; real detection needs
   Conditional Access / token-binding signals.
5. Dashboard has no authentication; localhost/trusted network only.
6. Thresholds are lab defaults, not tuned to any tenant baseline; no
   false-positive rate exists.
7. Mutation resilience 50% (pre-fix baseline) on six named synthetic
   variants across four rules; slow and distributed attacks evade
   count-in-window, per-IP rules by design.
8. MITRE 57% is tactic breadth from specs + KQL headers, not production
   coverage.
9. Compiler equivalence is threshold-level; window/sequencing semantics
   differ across Python, KQL, and Sigma.
10. Cost figures are dated, region-dependent estimates, not quotes.

---

## 10. Remediation plan (priority order)

**Before any jury/recruiter presentation**

1. Land legacy-auth aggregation; regenerate demo numbers, severity split,
   README, and screenshots together (8 detection events, one per rule, on
   the demo dataset). Verify by running the demo, not by editing text.
2. Resolve `success-after-failures` severity (code vs tables) and align
   spec, generated artifacts, README, and `docs/detections.md`. Do the same
   for risky-signin/legacy-auth severity wording.
3. Soften "equivalent artifacts" to the threshold-equivalence sentence (C2)
   everywhere, including slides.
4. Decide the T1550.001 tactic mapping; update code/spec/docs/coverage
   together if changed.
5. Update interview-guide test count to 215; state KQL/Sigma inventory
   explicitly; fix architecture diagram arrows.
6. Re-run mutation suite after distributed/per-user aggregation; publish
   post-fix numbers in README/CHANGELOG with the same prominence as the
   50% baseline, plus a legitimate-traffic negative scenario to watch
   false positives.

**Next engineering steps**

7. Offline validation in CI: `az bicep build`, `terraform fmt/validate`,
   Sigma conversion check, KQL syntax lint where feasible. Each converts a
   "not verified" row into evidence without a tenant.
8. Extend mutation testing and boundary tests to the remaining four rules.
9. Tighten `_is_mfa_failure` ("push" breadth) and reconsider
   `"other clients"`; report dropped no-timestamp events; decide empty-IP
   grouping in brute-force.
10. Compiler hardening: validate `config_keys`, tactic ID/name consistency,
    and fail loudly on unknown keys in `load_compiled_config`.
11. Dashboard: localhost bind + startup warning now; authentication/RBAC
    before any shared deployment.

**Productionisation (only with a real tenant and budget)**

12. Deploy to a test tenant: connectors, diagnostic settings, KQL analytic
    rules in audit/report-only mode, Policy in audit mode, SOAR with the
    account-disable step still disabled; measure ingestion cost against the
    estimator.
13. Baseline tuning period; measure alert volume and false positives per
    rule; add allowlists; only then enable incident creation.
14. Streaming ingestion, Conditional Access report-only pack, Defender XDR
    hunting variants — in that order, each measured before the next.

---

## 11. Bottom line

DefenderForge's value is not that it replaces Microsoft Sentinel, Entra ID
Protection, or a SOC. Its value is that one student built the whole loop —
collect, detect, investigate, respond, prevent — in testable code, measured
where it breaks (50% mutation resilience, per-IP fragility, slow-attack
evasion), and documented the limits. The audit findings above are mostly
about keeping the *claims* exactly as strong as the *evidence*: 215 tests,
42 synthetic demo events, 8 rules, 8 detection events on the curated demo
after the legacy-auth fix, 50% pre-fix mutation resilience, 57% MITRE tactic
breadth, zero tenant deployments. Stated that way, every number is
defensible — and defensible numbers are the whole point of detection
engineering.
