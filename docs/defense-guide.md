# DefenderForge — PFE Defense Guide

> **Who this guide is for.** The owner of DefenderForge: a Bachelor CSTC
> (Cybersecurity and Cloud Technology) student who must present and defend
> this project in front of a jury, in his own words. Everything here is in
> clear, simple English. Technical words are defined the first time they
> appear. Nothing here asks you to claim something that is not true.
>
> **The one rule of this defense:** every number you say must be a number you
> measured, and every limit must be said by you before the jury finds it.
> Juries forgive limits. They do not forgive invented results.

**Verified facts you can state (checked 2026-12-27):**

- 215 automated tests pass.
- The demo analyses 42 synthetic (invented) sign-in events.
- There are 8 detection rules. After the legacy-auth aggregation fix, the
  demo produces 8 detection events — one per rule — on this curated dataset.
  (Before the fix it produced 9, because legacy-auth alerted twice. If you
  present before re-running the fixed demo, say 9 and explain why. Always
  re-run the demo the morning of the defense and quote what it prints.)
- Mutation resilience (pre-fix baseline): 12/24 = 50%. After the
  distributed/per-user aggregation fix, read the new number from the
  README/CHANGELOG — do not quote a number from memory.
- MITRE ATT&CK breadth: 8 of 14 tactics = 57%, counted from detection specs
  plus curated KQL headers. It is a breadth indicator, not production
  coverage.
- The project was **not deployed to a real Azure tenant**. Bicep, Terraform,
  KQL, and PowerShell artifacts were not compiled or executed in the lab
  environment. All data is synthetic.

---

## 1. The problem

Companies move their identity system — the system that checks who you are
when you log in — to the cloud. For Microsoft customers, that system is
**Microsoft Entra ID** (formerly Azure Active Directory). Almost every serious
cloud attack starts with identity: a stolen password, a tricked employee, a
reused session token. The attacker does not break the door; he logs in with a
real key.

Microsoft gives defenders the raw material: **sign-in logs**, a record of
every login attempt (who, when, from which IP address, which country,
success or failure, and risk signals). But logs alone do not protect anyone.
Someone must write **detections**: rules that watch the logs and raise an
alert when the pattern looks like an attack. Writing good detections, testing
them, keeping them consistent across tools, and knowing where they fail —
that discipline is called **detection engineering**.

The problem DefenderForge addresses is a learning and engineering problem:

> How does a Microsoft security team go from raw Entra ID sign-in logs to
> tested detections, a SIEM deployment, guardrails that prevent
> misconfiguration, and an automated response — and how can one student
> build and measure that whole loop honestly, without a production tenant?

A **SIEM** (Security Information and Event Management) is the central system
that collects logs and runs detection rules on them. Microsoft's SIEM is
**Microsoft Sentinel**, built on **Log Analytics** (the log storage and query
service). Sentinel queries are written in **KQL** (Kusto Query Language).

DefenderForge is therefore a **lab**: a safe, synthetic copy of that loop,
built end to end, with its limits measured and written down.

---

## 2. Objectives

1. **Detect** the main identity attacks against Entra ID sign-ins with eight
   understandable, configurable rules, each mapped to MITRE ATT&CK.
2. **Express the same detections three ways** — Python (local and testable),
   Sentinel KQL (the production SIEM language), and Sigma (a portable,
   vendor-neutral detection format) — generated from one specification so
   they cannot silently drift apart.
3. **Build the platform as code**: Bicep and Terraform definitions for Log
   Analytics, Sentinel, Key Vault, Storage, and network rules, with secure
   defaults.
4. **Prevent** misconfiguration with Azure Policy guardrails, instead of
   only detecting it afterwards.
5. **Respond** with a SOAR playbook (Security Orchestration, Automation and
   Response — automated actions when an incident is created) and read-only
   PowerShell hunting scripts.
6. **Measure honestly**: automated tests, mutation testing of the detections
   themselves, a MITRE breadth score, and a cost estimator — with synthetic
   data clearly labelled and limitations documented.

Out of scope, by design: replacing Microsoft's own protections (Entra ID
Protection, Conditional Access), processing real user data, and claiming
production deployment.

---

## 3. Requirements

### 3.1 Functional requirements (what the system must do)

| # | Requirement | How it is met |
|---|---|---|
| F1 | Import Entra ID sign-in logs in Microsoft Graph JSON shape | Parser accepts Graph envelope or plain list |
| F2 | Detect 8 identity attack patterns (Section 6) | Python rules in `defenderforge/detections.py` |
| F3 | Make thresholds configurable without editing rule code | `DetectionConfig` dataclass |
| F4 | Attach evidence, severity, and MITRE mapping to every detection | `Detection` model; dashboard and exports show them |
| F5 | Store events and detections; export reports | SQLite storage; JSON/CSV export; HTML incident report; STIX 2.1 export |
| F6 | Group detections into incidents with dedup/suppression and timelines | Incident grouping command |
| F7 | Generate Sentinel KQL + Sigma + Python config from one spec | Detection-as-Code compiler; CI drift gate |
| F8 | Provide a curated Sentinel KQL pack beyond identity (audit logs, Azure activity, Key Vault) | 12 curated queries in `detections/` |
| F9 | Define the Azure platform in Bicep and Terraform | `infra/` and `terraform/` |
| F10 | Define preventive guardrails | 4 Azure Policy definitions in `policies/` |
| F11 | Automate first response to a Sentinel incident | Logic Apps SOAR playbook (notify + comment; account-disable step present but disabled) |
| F12 | Support manual investigation ("hunting") | Read-only PowerShell Microsoft Graph scripts |
| F13 | Visualise results | Local dashboard + JSON API, severity/MITRE charts, timeline, FR/EN toggle |
| F14 | Measure detection resilience and coverage breadth | Mutation testing; MITRE coverage score; Sentinel cost estimator |
| F15 | Train an analyst | Defensive scenarios: MFA fatigue, password spray, token theft |

### 3.2 Non-functional requirements (how well it must do it)

| # | Requirement | How it is met / limit |
|---|---|---|
| N1 | Runs anywhere, no installation friction | Python 3.10+ standard library only — zero dependencies; Docker option |
| N2 | Deterministic, reproducible demo | Synthetic dataset (`@contoso.example`, RFC 5737 documentation IPs); mutation suite seeded (seed 42) |
| N3 | Tested | 215 automated tests; CI drift gate for generated artifacts |
| N4 | Honest scope | Synthetic data labelled everywhere; undeployed artifacts declared; no invented metrics |
| N5 | Least privilege | PowerShell scripts read-only; Key Vault RBAC + purge protection; Storage no public access, TLS 1.2; SOAR destructive step disabled |
| N6 | Works offline | Server-rendered dashboard, inline SVG, no CDN |
| N7 | Explainable by its owner | Small pure-function rules; thresholds in one config; docs per component |
| N8 | Cost awareness | Sentinel cost estimator with labelled assumptions; deploy guide cost warnings |
| — | Real-time streaming | **Not met** — batch/file-based engine (roadmap: Event Hub + Functions) |
| — | Dashboard authentication | **Not met** — localhost/trusted network only (roadmap: auth + RBAC) |
| — | Production scale | **Not claimed** — SQLite and in-memory grouping are lab choices |

Saying "not met, and here is the roadmap item" is a strong defense answer.
Pretending N-requirements are met is how defenses fail.

---

## 4. Architecture

```mermaid
flowchart LR
    subgraph Identity["Microsoft Entra ID (identity)"]
        S[Sign-in logs]
        A[Audit logs]
    end
    subgraph Lab["DefenderForge lab (verified locally)"]
        P[Python engine<br/>8 rules]
        DB[(SQLite)]
        D[Dashboard + API]
        SPEC[Detection specs<br/>JSON, one per rule]
        COMP[Compiler]
    end
    subgraph Generated["Generated artifacts (not deployed)"]
        K[Sentinel KQL<br/>8 generated + 12 curated]
        G[Sigma rules<br/>generated + hand-written]
    end
    subgraph Azure["Azure platform as code (not deployed)"]
        LA[Log Analytics]
        SE[Microsoft Sentinel]
        KV[Key Vault]
        ST[Storage]
        POL[Azure Policy]
        SO[SOAR playbook<br/>Logic Apps]
    end
    PS[PowerShell Graph scripts<br/>read-only hunting]
    S -->|JSON export shape| P --> DB --> D
    SPEC --> COMP --> K
    SPEC --> COMP --> G
    COMP -->|Python config| P
    S -.->|connector, in a real tenant| LA --> SE
    A -.-> LA
    K -.->|analytic rules, in a real tenant| SE
    SE -.-> SO
    PS -.->|reads via Graph API| S
    POL -.->|guardrails| KV
    POL -.-> ST
```

How to read it in the defense: **solid arrows run today in the lab** (Python
engine, SQLite, dashboard, compiler). **Dashed arrows are the production path
the artifacts are written for** (Entra ID connector into Log Analytics,
Sentinel analytic rules, SOAR trigger, Policy assignment) — designed and
documented, not deployed. That one sentence separates you from every student
who shows a cloud diagram and hopes nobody asks "did you deploy it?"

Data flow in the lab: `signins.json → parser → SignInEvent list → 8 rules →
detections → SQLite → dashboard / API / JSON / CSV / incident report`.

Three words the jury may test — know them cold:

- **Rule**: a detection definition ("alert when one IP fails against ≥5
  users in 30 minutes"). DefenderForge has 8 Python rules.
- **Detection event**: one firing of one rule. One rule can fire many times.
  The demo: 42 sign-in events → 8 rules → 8 detection events after the
  legacy-auth fix (9 before it, because legacy-auth fired per sign-in).
- **Incident**: an analyst case grouping related detection events (same
  user/IP, close in time), deduplicated, with a timeline. Sentinel creates
  incidents from alerts; DefenderForge groups locally. The demo number
  counts detection events, not incidents.

---

## 5. Components: what, how, why, how tested

### 5.1 Python detection engine

- **What:** parses Entra ID sign-in JSON (the shape Microsoft Graph returns
  from `/auditLogs/signIns`), runs 8 rules, stores events and detections in
  SQLite, exports JSON/CSV, serves the dashboard.
- **How:** each rule is a pure function `(events, config) -> list[Detection]`.
  "Pure" means same input, same output, no side effects — so each rule is
  unit-tested alone. Thresholds live in one `DetectionConfig`. Identity
  grouping normalises the user name (`strip().lower()`) because Entra ID
  user names are case-insensitive — a bug the mutation suite caught.
- **Why Python, why standard library only:** the logic must be testable
  locally without a tenant; zero dependencies means it runs anywhere and has
  no supply-chain risk (no third-party code to trust).
- **Tested by:** unit tests per rule (positive: attack pattern fires;
  negative: normal pattern does not), threshold boundary tests, and the
  demo/mutation suites. Part of the 215 tests.

### 5.2 The eight rules (know each one: pattern, threshold, MITRE, false positive)

MITRE ATT&CK is the public catalogue of attacker techniques. Mapping a rule
to a technique (e.g. T1110.003) says which attacker behaviour it watches for.

| Rule | Pattern it catches | Default threshold | MITRE | Severity | Typical false positive |
|---|---|---|---|---|---|
| impossible-travel | Same user succeeds in two far places too fast to travel | >500 km and >900 km/h implied speed | T1078 Valid Accounts | High | VPN exit node, mobile carrier NAT |
| mfa-fatigue | Attacker spams MFA push approvals hoping the user taps "approve" | ≥5 MFA denials/failures per user / 10 min | T1621 MFA Request Generation | High | User fumbling their phone |
| password-spray | One IP tries few common passwords against many users | ≥5 distinct users failing from 1 IP / 30 min, ≤3 failures each | T1110.003 Password Spraying | High | Shared NAT / company egress IP |
| brute-force | Many password guesses against one account | ≥8 failures, same user+IP / 15 min | T1110.001 Password Guessing | Medium | Forgotten password after rotation |
| legacy-auth | Old protocols (IMAP/POP3/SMTP/Exchange ActiveSync) that cannot enforce MFA | Any use; aggregated per user/client/IP window | T1078 Valid Accounts | Medium (success) / Low (failure) | Old scanner or printer; inventory first |
| risky-signin | Entra ID Protection flags the sign-in medium/high risk and it still succeeds, not remediated or dismissed | Single event | T1078 Valid Accounts | Critical (high risk) / High (medium) | Legitimate travel; pair with Conditional Access |
| token-replay | Same session token appears from two IPs — possible token theft | ≥2 IPs per session / 60 min | T1550.001 Application Access Token | Critical | Mobile IP churn; session field is a synthetic stand-in in the lab |
| success-after-failures | A success right after a failure burst — the guess may have worked | Success after ≥5 failures / 30 min | T1110 Brute Force | High in code (docs table says Critical — know this inconsistency and which one you fixed) | User finally remembers the password |

**MFA** = multi-factor authentication (password + phone approval, for
example). **Legacy auth** = old login protocols that cannot do MFA, which is
why attackers love them and why Conditional Access should block them.

### 5.3 Detection-as-Code compiler

- **What:** one JSON spec per rule (`detections/specs/<id>.json`: filters,
  grouping, threshold, window, MITRE, severity, false-positive notes) is the
  single source of truth. The compiler generates Sentinel KQL
  (`detections/kql/`), Sigma YAML (`sigma/generated/`), and the Python
  engine config (`generated_rules.json`).
- **How:** deterministic generation (sorted keys, stable formatting, UUIDv5
  rule IDs from the rule name), hand-rendered YAML so no dependency is
  needed. `compile --check` regenerates everything in memory and fails CI
  if a committed artifact was hand-edited — the **drift gate**.
- **Why:** in real teams, the same detection is maintained by hand in the
  SIEM, in Sigma, and in test code, and the copies drift. One spec removes
  that class of error.
- **Tested by:** spec schema validation, golden-file checks, compiled config
  asserted equal to engine defaults, threshold−1 vs threshold boundary
  behaviour for spray/brute-force/MFA-fatigue.
- **Honest limit (say it yourself):** equivalence is **threshold-level**, not
  full semantic equivalence. Generated KQL uses fixed `bin()` time windows,
  Python uses sliding windows; Sigma cannot express geo-speed maths, so the
  impossible-travel Sigma rule is an input selection for a correlation rule;
  success-after-failures sequencing and conditional severities do not fully
  survive translation. The Python rule logic is hand-written; only its
  thresholds come from the spec.

### 5.4 Curated Sentinel KQL pack (12 queries)

- **What:** hand-written KQL for SigninLogs, AuditLogs, AzureActivity, and
  Key Vault diagnostics — identity plus platform attacks (account
  manipulation, policy/NSG changes, secret-access spikes, public storage,
  VM script extension). Each file header carries MITRE mapping, severity,
  required tables, and tuning notes.
- **Why:** identity is the front door, but a Microsoft security team also
  watches the platform. This pack is where the MITRE breadth beyond the two
  Python tactics comes from.
- **Tested by:** reading and header conventions only. **Not executed** in
  Log Analytics. Column availability varies by licence/connector (risk
  fields need Entra ID P2). First production step: run each query in a test
  workspace, check columns, tune thresholds, enable as analytic rule in
  audit mode before creating incidents.

### 5.5 Sigma rules

- **What:** Sigma is a vendor-neutral YAML format for detections; a backend
  converts it to a specific SIEM's query language. DefenderForge has
  hand-written Sigma mirroring the identity detections plus 8 generated
  rules (`status: experimental`).
- **Why:** portability — the detection logic survives a SIEM change, and
  writing Sigma proves the logic is understood, not copied from a query
  gallery.
- **Limit:** field names follow a small mapping table; a real backend may
  need field adjustments. Not conversion-tested with sigma-cli yet.

### 5.6 Infrastructure as code: Bicep and Terraform

- **What:** declarative definitions of Log Analytics, Sentinel onboarding,
  Key Vault (RBAC access control, purge protection), Storage (no public
  access, TLS 1.2 minimum), NSG (network security group — firewall rules),
  and diagnostic settings. Bicep is Microsoft's native language for Azure;
  Terraform is the multi-cloud alternative with state management.
- **Why both:** to compare them on the same platform — Bicep gets day-one
  Azure resource support; Terraform is portable but you operate its state
  file. That comparison is a defensible engineering opinion.
- **Secure defaults are the point:** deny-by-default networking, no public
  blob access, RBAC instead of access keys, diagnostics everywhere
  (you cannot detect what you do not log).
- **Tested by:** not compiled or applied in the lab environment. Say:
  "written to production conventions; first validation is `az bicep build`
  / `terraform validate`, then a what-if/plan in a test subscription, with
  the cost warnings in the deploy guide."

### 5.7 Azure Policy guardrails

- **What:** 4 policy definitions: deny public blob access, require HTTPS,
  deny RDP from the internet, require diagnostic settings. Azure Policy
  evaluates resources and can audit or deny non-compliant deployments.
- **Why:** prevention beats detection. A policy that blocks public storage
  is better than a detection that finds it afterwards.
- **Limit:** never assigned, even in audit mode. Correct rollout: audit
  first, review findings, then deny.

### 5.8 SOAR playbook (Logic Apps)

- **What:** when Sentinel creates an incident, the playbook notifies
  (Teams/email) and adds an incident comment. An account-disable step exists
  as a placeholder and ships **disabled**, with warnings.
- **Why disabled:** automated destructive action on a false positive locks a
  real employee out. Notify-and-comment first; automate disable only after
  the detection's precision is measured.
- **Limit:** never triggered against a real Sentinel incident.

### 5.9 PowerShell Graph hunting scripts

- **What:** read-only scripts using Microsoft Graph (Microsoft's API for
  Entra ID data): risky sign-ins, legacy-auth usage, detection export.
- **Why read-only:** least privilege — a hunting tool needs
  `AuditLog.Read.All`-style scopes, not write access. If the script or its
  credentials leak, the blast radius is read-only.
- **Limit:** not executed against a tenant; permission consent is a tenant
  admin decision.

### 5.10 Dashboard, incidents, exports, extras

- Local dark dashboard (severity/MITRE charts, timeline, FR/EN toggle, JSON
  API with OpenAPI description), incident grouping with dedup/suppression,
  STIX 2.1 export (a standard format for sharing threat intelligence), HTML
  incident report, IOC matching (indicators of compromise: known-bad IPs,
  domains, hashes), plugin loader for custom detections, Sentinel cost
  estimator, MITRE coverage score.
- **Limits:** no dashboard authentication (localhost only); plugin loading
  is code execution by design — only load plugins you wrote or reviewed;
  cost numbers are labelled estimates from dated price assumptions, not
  quotes.

---

## 6. Technology choices, justified

| Choice | Alternative | Justification |
|---|---|---|
| Python, standard library only | Frameworks, pip packages | Testable logic anywhere; zero supply-chain risk; the project is about detections, not web framework skill |
| SQLite | PostgreSQL / cloud database | One file, zero administration at lab scale; honest limit: not for tenant volume |
| Server-rendered dashboard, inline SVG, no CDN | React SPA | Works offline; no build chain; nothing loaded from the internet |
| KQL for Sentinel | Generic SQL | KQL is the native Sentinel/Log Analytics language; production detections live there |
| Sigma | SIEM-only rules | Portability and proof of understanding; industry-standard sharing format |
| Bicep **and** Terraform | Only one | Deliberate comparison: native day-one support vs multi-cloud + state cost |
| Azure Policy | Detection only | Prevention beats detection for known misconfigurations |
| Logic Apps SOAR | Custom code response | Native Sentinel automation; destructive step disabled until precision is proven |
| PowerShell + Graph | Portal clicking | Repeatable, least-privilege, scriptable hunting — how Microsoft admins actually work |
| Synthetic data | Real tenant logs | No tenant, no personal data, deterministic tests; cost: no real-world efficacy claim |
| MITRE ATT&CK mapping | Ad-hoc labels | Common language with every SOC; makes breadth measurable (57% indicator) |

**Zero Trust** (the security model: never trust by default, verify
explicitly, least privilege, assume breach) appears as: risk-based
detections and MFA-fatigue detection (verify explicitly), RBAC Key Vault /
read-only Graph scopes / Policy guardrails (least privilege), token-replay
detection + SOAR + diagnostics everywhere (assume breach). Know this answer;
juries ask it.

---

## 7. Testing methodology

1. **Unit tests per rule.** Positive case (attack pattern fires), negative
   case (normal pattern does not), threshold boundaries. Rules are pure
   functions, so tests need no database or network.
2. **Compiler tests.** Spec validation errors name the file and field;
   golden outputs; compiled Python config equals engine defaults;
   threshold−1 events do not fire, threshold events do (spray, brute-force,
   MFA fatigue explicitly).
3. **Drift gate in CI.** `compile --check` fails the build if generated
   KQL/Sigma/Python config no longer match the specs. Hand-editing a
   generated file is caught automatically.
4. **Demo as an end-to-end test.** 42 synthetic events exercising all 8
   rules; expected detection events known in advance (8 after the
   legacy-auth aggregation fix; 9 before it, explained by per-event
   alerting).
5. **Mutation testing of detections.** Borrowed from software mutation
   testing: mutate the *attack* the way an adaptive adversary would, and
   measure whether the detection still fires. Four baseline scenarios
   (brute-force, password spray, MFA fatigue, impossible travel) × six
   variants: IP rotation, slow-down (30× gaps), username casing,
   distributed sources, interleaved legitimate traffic, threshold-skimming
   (bursts of threshold−1). Deterministic, seed 42.
   - **Pre-fix result: 12/24 = 50%** — brute-force 2/6, password-spray 2/6,
     mfa-fatigue 4/6, impossible-travel 4/6.
   - **What it taught:** per-IP grouping is fragile against rotation and
     distribution; per-account grouping (MFA fatigue) holds up better; every
     count-in-window rule loses to patience (slow-down, skimming); casing
     originally evaded three rules — a real bug, fixed by normalising user
     names. The distributed/per-user aggregation fix targets the per-IP
     weakness; its post-fix score must be read from README/CHANGELOG after
     re-running, and watched for false positives from shared NAT/egress.
   - **Limit:** six hand-written variants on synthetic data measure rule
     behaviour, not real-world detection efficacy. Four of eight rules are
     not mutation-tested yet.
6. **What is not tested:** Bicep/Terraform compilation and deployment, KQL
   execution, PowerShell against Graph, Policy assignment, Logic Apps
   triggering, Sigma backend conversion, performance at tenant volume,
   false-positive rate on real traffic. List these before the jury does.

Total: **215 tests passing** (verified 2026-12-27). Test count is not code
coverage percentage — do not invent one.

---

## 8. Security analysis

**Threats the project detects:** credential guessing and spraying, MFA
fatigue, legacy-protocol MFA bypass, risky sign-ins that succeed, session
token replay, impossible travel, and success after a failure burst — plus,
in curated KQL, account manipulation, policy/NSG tampering, Key Vault secret
access spikes, and public storage exposure.

**Security of the project itself:**

- Synthetic data only (`@contoso.example`, RFC 5737 IPs); no real tenant,
  user, or secret in the repository.
- Least privilege: read-only Graph scripts; Key Vault RBAC + purge
  protection; Storage private + TLS 1.2; deny-by-default NSG.
- Safe automation: SOAR account-disable disabled by default; notification
  and commenting first.
- No third-party Python dependencies to compromise.
- **Known weakness:** dashboard has no authentication — localhost/trusted
  network only, stated in README and architecture docs. Authentication +
  RBAC is the first productionisation step.
- **Plugin loader** executes local code by design: only load plugins you
  wrote or reviewed.
- **Privacy note for production:** sign-in logs contain user names and IPs
  (personal data). A real deployment needs access control, retention limits,
  and a legal basis — the lab avoids the issue by using invented data, and
  you should be able to say so.

**What the project does not do:** it does not replace Entra ID Protection
risk detection, Conditional Access enforcement, token binding, or a staffed
SOC. It is detection content and lab tooling around those controls.

---

## 9. Limitations (say them first, in this order)

1. **Lab, synthetic data.** No real tenant, no real users, no measured
   real-world efficacy or false-positive rate.
2. **Cloud artifacts not deployed or compiled** in the lab environment:
   Bicep, Terraform, KQL, Policy, Logic Apps, PowerShell are written to
   production conventions with validation steps and cost warnings, not
   proven in a tenant. Licence prerequisites apply (e.g. Entra ID P2 for
   risk signals).
3. **Batch engine**, not real-time streaming.
4. **Token-replay uses a synthetic session field**; production detection
   needs Conditional Access / token-binding signals.
5. **Dashboard unauthenticated**; localhost only.
6. **Thresholds are lab defaults**, not tuned to a tenant baseline.
7. **Mutation resilience 50% pre-fix** on named synthetic variants; slow and
   distributed attacks evade per-IP, count-in-window rules by design.
8. **MITRE 57% is tactic breadth** from specs + KQL headers, not coverage.
9. **Compiler equivalence is threshold-level**; window/sequencing semantics
   differ across Python, KQL, and Sigma.
10. **Cost figures are dated estimates**, not quotes.

---

## 10. Future work (in the order you would actually do it)

1. Offline validation in CI: `az bicep build`, `terraform validate`, Sigma
   conversion check — evidence without a tenant.
2. Test-tenant deployment: connectors, diagnostic settings, KQL analytic
   rules and Policy in audit/report-only mode, SOAR with disable still off;
   compare real ingestion cost with the estimator.
3. Baseline tuning: measure alert volume and false positives per rule, add
   allowlists, then enable incident creation.
4. Extend mutation and boundary testing to the remaining four rules; add a
   legitimate-distributed-failures scenario to guard the aggregation fix.
5. Conditional Access policy pack (JSON, report-only guidance) — the
   prevention counterpart to legacy-auth/risky-signin detection.
6. Dashboard authentication + RBAC; retention/privacy story for real data.
7. Real-time ingestion (Event Hub + Azure Functions); Defender XDR advanced
   hunting KQL variants; ARM/Bicep deployment of analytic rules from the
   KQL pack.

---

## 11. Likely jury questions — short honest answers

**Q1. What is DefenderForge in one sentence?**
A Microsoft identity-security detection-engineering lab: eight tested Entra
ID sign-in detections in Python, generated Sentinel KQL and Sigma from the
same specs, Bicep/Terraform platform code, Azure Policy guardrails, a SOAR
playbook, and read-only PowerShell hunting — on synthetic data, with limits
measured and documented.

**Q2. Did you deploy it to Azure?**
No. It is a lab; nothing was deployed to a real tenant, and the cloud
artifacts were not compiled or executed in my environment. They are written
to production conventions, and the deploy guide gives validation steps and
cost warnings. My next step would be offline validation (`az bicep build`,
`terraform validate`), then a test tenant in audit mode.

**Q3. Is the data real?**
No — synthetic users (`@contoso.example`) and RFC 5737 documentation IPs,
labelled everywhere. That makes the demo deterministic and safe, and it
means I cannot claim a real-world detection rate or false-positive rate.

**Q4. Why 8 rules but 9 detections in the demo screenshot?**
Rules are definitions; detection events are firings. Legacy-auth originally
alerted per sign-in, so one success plus one failure for the same user made
two rows: 9 detection events from 8 rules. I aggregated legacy-auth per
user/client/IP window, so the demo now produces 8 detection events, one per
rule, on this curated dataset. On real data, counts per rule vary.
*(Only say "now" if you re-ran the fixed demo and saw 8.)*

**Q5. What is an incident, then?**
An analyst case grouping related detection events — same user or IP, close
in time — deduplicated with a timeline. Sentinel builds incidents from
alerts; DefenderForge groups locally. The demo headline counts detection
events, not incidents.

**Q6. Why Python *and* KQL *and* Sigma for the same detections?**
Python makes logic testable locally without a tenant; KQL is where it runs
in production Sentinel; Sigma makes it portable across SIEMs. One spec
generates all three so they cannot drift silently.

**Q7. Are the three versions equivalent?**
Thresholds are equivalent and tested, including threshold−1 vs threshold
boundary behaviour. Full semantics are not identical: KQL bins time into
fixed windows, Python slides; Sigma cannot express geo-speed or the
success-after-failures sequence completely; conditional severities collapse
to one value. I documented those differences instead of hiding them.

**Q8. Your mutation score is only 50%. Is the project weak?**
50% (12/24, pre-fix baseline) measures six named attacker adaptations
against four rules. It found real weaknesses: per-IP grouping falls to IP
rotation and distributed sources, and every count-in-window rule loses to a
patient attacker. It also caught a real bug — username casing split grouping
keys — which I fixed. A measured 50% with an explanation and a fix in
progress is stronger engineering than an unmeasured claim of coverage.
Post-fix numbers are in the README/CHANGELOG after re-running the suite.

**Q9. What does 57% MITRE coverage mean?**
Breadth only: 8 of 14 ATT&CK tactics are touched by the eight specs plus the
12 curated KQL headers. The Python engine itself covers two tactics. One
detection in a tactic is not production coverage of that tactic.

**Q10. How do you handle false positives?**
Configurable thresholds and windows, severity graduation, per-rule tuning
notes (VPN egress for impossible travel, shared NAT for spray), and — in
production — a baseline period in audit/report-only mode with allowlists
before enabling incident creation. I have no measured false-positive rate;
synthetic data cannot give one.

**Q11. Bicep or Terraform?**
Bicep is Microsoft-native with day-one resource support and no state file to
operate. Terraform is multi-cloud but state management is its operational
cost. I built the same platform in both to compare them honestly.

**Q12. What would Sentinel cost, and how do you control it?**
Ingestion per GB plus retention beyond the included period. Controls: daily
cap, short retention, filtering noisy tables at ingestion, commitment tiers
at scale, budget alerts. My estimator uses labelled, dated price assumptions
— it is an estimate, not a quote — and the deploy guide warns before any
command.

**Q13. Where is Zero Trust in your project?**
Verify explicitly: risk-based and MFA-fatigue detections. Least privilege:
RBAC Key Vault, read-only Graph scopes, Policy guardrails. Assume breach:
token-replay detection, SOAR response, diagnostics everywhere.

**Q14. Token replay — can you really detect that from sign-in logs?**
In the lab, the rule groups a synthetic session field across IPs. Real
sign-in logs do not reliably expose a token ID for this; production
detection uses Conditional Access, token binding, and Entra ID Protection
signals. The rule demonstrates the correlation logic and documents the
stand-in.

**Q15. Why is the dashboard unauthenticated?**
It is a local lab tool, bound for localhost/trusted network use, and the
limit is documented. Authentication and RBAC are the first
productionisation step, before any shared deployment. I would never expose
it as-is.

**Q16. How is this different from just using Microsoft's built-in detections?**
It does not replace them. Entra ID Protection and Conditional Access are the
controls; DefenderForge is detection content, testing methodology, and lab
tooling around them — the work a detection engineer does to understand,
extend, and validate what the platform gives.

**Q17. What was the hardest bug?**
Username casing: grouping by the raw user name let `User@`, `user@`, and
`USER@` split one account into three groups and evade per-user thresholds.
Entra ID names are case-insensitive, so grouping now normalises case. The
mutation suite found it — which is why I built the suite.

**Q18. How would you productionise it?**
Offline-validate the IaC and queries, deploy to a test tenant with
connectors and diagnostics, run KQL rules and Policy in audit mode, baseline
and tune per rule, measure cost against the estimator, add dashboard auth,
then enable incident creation and only later consider automated account
disable.

**Q19. What are the project's limitations?**
Section 9 — say the first four without being prompted: synthetic lab, not
deployed, batch engine, synthetic token field, unauthenticated dashboard,
untuned thresholds, 50% pre-fix mutation resilience, 57% breadth indicator,
threshold-level compiler equivalence.

**Q20. Did you use AI assistance? How much of this is your work?**
Answer truthfully and calmly; see Section 12. The short form: disclose what
tools you used, what they helped with, and what you did yourself —
understanding, choosing, testing, fixing, and being able to modify and
explain every component live. Never claim unaided authorship for work that
was assisted, and never let the jury discover assistance you hid.

---

## 12. Disclosing AI-assisted development

This is advice, not a script to memorise. Adapt it to what actually happened
and to your institution's rules.

1. **Check your institution's policy first.** Your school or jury may require
   a written declaration of AI use, may allow it with disclosure, or may
   restrict it for graded work. Follow that policy exactly; if it requires a
   declaration in the report, put it there before the defense, not after a
   question.
2. **Disclose proactively, briefly, without apologising.** One honest
   paragraph in the report and one sentence in the presentation: which tools
   assisted (for example code generation, documentation drafting, review),
   and what remained yours (problem definition, architecture choices,
   thresholds, testing, bug fixes, validation, and final responsibility).
   Only state what is true for you.
3. **Be able to prove understanding live.** The real test is not who typed
   the code; it is whether you can explain each rule's threshold, change a
   threshold and predict the test result, walk the compiler's drift gate,
   and explain why mutation resilience is 50%. Practise modifying the
   project in front of someone: change `brute_force_count`, re-run tests,
   break a spec, watch `compile --check` fail, fix it.
4. **Keep evidence of your process.** Git history, test runs, the audit
   report, and your own notes show iteration and judgement. If asked, show
   the casing bug fix and the legacy-auth aggregation fix as examples of
   measured, understood changes.
5. **Never fabricate.** Do not invent a deployment, a user, a metric, or a
   contribution split. If you do not know an answer, say what you would
   check and how. Juries respect "I have not tested that; here is how I
   would" far more than a confident guess.

A defensible closing line, if it is true for you: "I used AI assistance as a
development tool, the same way engineers use documentation and code review.
The design decisions, the testing, the measured limits, and every claim in
this presentation are mine, and I can explain and modify any part of the
system."

---

## 13. Defense-day checklist

- [ ] Re-run: full test suite (expect 215 passing), demo (quote the printed
      detection count), mutation suite (quote README/CHANGELOG post-fix
      number if the fix landed, else 12/24 = 50% pre-fix baseline).
- [ ] Regenerate screenshots if demo numbers changed; no duplicate
      legacy-auth labeling anywhere.
- [ ] Know the three definitions: rule, detection event, incident.
- [ ] Know each rule's threshold, MITRE technique, and one false positive.
- [ ] Say the limitations (Section 9) before questions.
- [ ] Prepare the AI-assistance disclosure per your institution's policy.
- [ ] Have the repository open locally; be ready to change a threshold and
      re-run a test live.
- [ ] Close with future work in priority order (Section 10), not a wish
      list.

**Final reminder.** DefenderForge does not need to be bigger than it is. A
lab that detects eight identity attacks, generates its own SIEM content from
one spec, measures its own evasion rate at 50%, and states exactly what was
never deployed is already a serious Bachelor-level project — as long as every
claim you make is exactly as strong as the evidence behind it.
