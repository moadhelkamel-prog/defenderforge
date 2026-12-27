# 🛡️ DefenderForge

**Microsoft identity & cloud detection engineering lab** — Entra ID sign-in
detections in Python, a Microsoft Sentinel KQL pack, Sigma rules, Bicep +
Terraform infrastructure, Azure Policy guardrails, a SOAR playbook, PowerShell
Graph tooling, and a local dashboard. One repository that walks the whole
Microsoft security stack: **collect → detect → investigate → respond → prevent**.

[![CI](https://github.com/moadhelkamel-prog/defenderforge/actions/workflows/ci.yml/badge.svg)](https://github.com/moadhelkamel-prog/defenderforge/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![Tests](https://img.shields.io/badge/tests-241-success)
![License](https://img.shields.io/badge/license-MIT-lightgrey)
![Data](https://img.shields.io/badge/demo%20data-synthetic-orange)

> **Honest scope:** DefenderForge is a personal lab / portfolio project. The
> demo dataset is synthetic (`@contoso.example`, RFC 5737 IPs). The Bicep,
> Terraform, KQL, Policy and Logic Apps artifacts are written to production
> conventions but have **not been deployed to a real tenant** — deployment
> guides include cost warnings and validation steps. No metrics are invented:
> every number in this README comes from running the code or the test suite.

![DefenderForge dashboard overview (synthetic demo data)](docs/screenshots/dashboard-overview.svg)

## ⚡ Quickstart in 60 seconds

```bash
git clone https://github.com/moadhelkamel-prog/defenderforge.git
cd defenderforge
python3 -m defenderforge demo --memory        # analyse synthetic Entra ID logs
python3 -m defenderforge demo --serve         # + dashboard at http://127.0.0.1:8080
python3 -m unittest discover -s tests         # full test suite
```

Zero dependencies — Python 3.10+ standard library only. Docker:
`docker compose up --build`.

Demo output (real, from the synthetic dataset — 42 events, 8 detections — one per rule):

```text
DefenderForge demo — SYNTHETIC data (@contoso.example, RFC 5737 IPs)
Events analysed : 42
Detections      : 8
By severity     : critical=2, high=4, medium=2
```

## 🧭 Architecture

```mermaid
flowchart LR
    subgraph Identity["Microsoft Entra ID"]
        S[Sign-in logs]
        A[Audit logs]
    end
    subgraph Detect["Detection engineering"]
        P[Python engine<br/>8 rules]
        K[Sentinel KQL pack<br/>12 queries]
        G[Sigma rules<br/>8+ rules]
    end
    subgraph Platform["Azure platform"]
        LA[Log Analytics]
        SE[Microsoft Sentinel]
        KV[Key Vault]
        ST[Storage]
    end
    subgraph Respond["Response"]
        D[Dashboard + API]
        SO[SOAR playbook<br/>Logic Apps]
        PS[PowerShell<br/>Microsoft Graph]
    end
    S --> P --> D
    S --> LA --> SE --> K
    A --> LA
    SE --> SO
    PS --> S
    B[Bicep / Terraform] -.-> LA & KV & ST
    POL[Azure Policy] -.-> KV & ST
```

## 🔎 Python detection engine (Entra ID sign-ins)

Parses Entra ID sign-in log JSON (Graph envelope or plain list), stores events
and detections in SQLite, exports JSON/CSV reports, and serves a dashboard.

| Rule | What it catches | MITRE ATT&CK | Severity |
|---|---|---|---|
| `impossible-travel` | Same user, two countries, physically impossible speed | T1078 Valid Accounts | High |
| `mfa-fatigue` | MFA push spam / denied prompts burst | T1621 MFA Request Generation | High |
| `password-spray` | One IP, many users, few attempts each | T1110.003 Password Spraying | High |
| `brute-force` | One user + IP, many failures | T1110.001 Password Guessing | Medium |
| `legacy-auth` | IMAP / POP3 / SMTP / EAS (no MFA possible), aggregated per user+IP | T1078 Valid Accounts | Medium (Low if all failed) |
| `risky-signin` | High/medium risk sign-in that succeeded, not remediated/dismissed | T1078 Valid Accounts | Critical (high risk) / High (medium) |
| `token-replay` | Same session token seen from two IPs | T1550.001 Application Access Token | Critical |
| `success-after-failures` | Success right after a failure burst | T1110 Brute Force | High (Medium if success IP differs) |

Thresholds are configurable (`DetectionConfig`); every detection carries
evidence, severity and MITRE mapping. See [docs/detections.md](docs/detections.md).

## ☁️ The Microsoft stack, end to end

| Layer | Artifact | What it does |
|---|---|---|
| **Detect (SIEM)** | [`detections/`](detections/README.md) | 12 Sentinel KQL analytics rules: SigninLogs, AuditLogs, AzureActivity, Key Vault diagnostics |
| **Detect (portable)** | [`sigma/`](sigma/) | Sigma rules mirroring the identity detections |
| **Map** | [`mitre/`](mitre/README.md) | ATT&CK Navigator layer generated from the detections |
| **Build** | [`infra/`](infra/README.md) | Bicep: Log Analytics, Sentinel onboarding, Key Vault (RBAC, purge protection), Storage (no public access, TLS 1.2), NSG, diagnostics |
| **Build (alt)** | [`terraform/`](terraform/README.md) | Same core platform in Terraform (azurerm) |
| **Prevent** | [`policies/`](policies/README.md) | Azure Policy: deny public blob, require HTTPS, deny RDP from internet, require diagnostics |
| **Respond** | [`playbooks/`](playbooks/README.md) | Logic Apps SOAR: Sentinel incident → Teams/email + incident comment (account-disable placeholder, disabled) |
| **Hunt** | [`powershell/`](powershell/README.md) | Read-only Microsoft Graph scripts: risky sign-ins, legacy auth, detection export |
| **Train** | [`scenarios/`](scenarios/README.md) | Defensive lab walkthroughs: MFA fatigue, password spray, token theft |
| **Visualise** | `defenderforge/dashboard.py` | Dark dashboard, severity/MITRE charts, timeline, JSON API — no CDN |

## 🎯 MITRE ATT&CK coverage

| Tactic | Techniques covered | Where |
|---|---|---|
| Initial Access (TA0001) | T1078, T1078.004 | Python, KQL 01/04/12, Sigma |
| Credential Access (TA0006) | T1110, T1110.001, T1110.003, T1621, T1550.001 | Python, KQL 02/03/11, Sigma |
| Persistence (TA0003) | T1098 Account Manipulation | KQL 05, Sigma |
| Defense Evasion (TA0005) | T1562 / policy & NSG changes | KQL 07/10 |
| Collection / Exfiltration | Key Vault secret access spike, public storage | KQL 06/08 |
| Execution (TA0002) | T1059 via VM script extension | KQL 09 |

Load [`mitre/defenderforge-layer.json`](mitre/defenderforge-layer.json) in the
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) for the heat map.

## 🆚 Why this is more than a log parser

| Capability | Typical portfolio script | DefenderForge |
|---|---|---|
| Identity detections | 1–2 regex checks | 8 rules, configurable, MITRE-mapped, evidence |
| SIEM content | — | 12 Sentinel KQL rules with tuning notes |
| Portable detections | — | Sigma pack + Navigator layer |
| Infrastructure | — | Bicep **and** Terraform, hardened defaults |
| Guardrails | — | 4 Azure Policy definitions |
| Response | — | SOAR playbook with safety warnings |
| Tooling | — | PowerShell Graph scripts, least-privilege scopes |
| Quality | — | 241 tests, 88% line coverage (measured, see below), CI + CodeQL + Checkov + Gitleaks + Bandit, SHA-pinned actions, digest-pinned Docker |
| Detection-as-Code | — | 1 spec → KQL + Sigma + Python, CI drift gate |
| Detection resilience | — | Mutation testing with per-rule resilience scores |

## 🧬 Detection-as-Code compiler — write once, deploy everywhere

Each identity detection is defined **once** in a declarative spec
([`detections/specs/*.json`](detections/specs/): source table, filters,
grouping, threshold, window, MITRE, severity). The compiler generates three
threshold-consistent artifacts — drift-checked between your SIEM, your Sigma backend and
your local lab:

```bash
python3 -m defenderforge compile           # specs → KQL + Sigma + Python config
python3 -m defenderforge compile --check   # CI drift gate (fails if stale)
```

Outputs: [`detections/kql/`](detections/kql/) (Sentinel), [`sigma/generated/`](sigma/generated/),
`defenderforge/generated_rules.json`. Equivalence is tested: compiled
thresholds must match the engine, and threshold−1 vs threshold synthetic
events must behave exactly as the spec says. See
[docs/detection-as-code.md](docs/detection-as-code.md).

## 🧪 Detection mutation testing — how resilient are the rules?

Borrowed from software mutation testing: mutate synthetic attacks (IP
rotation, slow-down timing, username casing, distributed sources,
interleaved legit traffic, threshold-skimming) and measure which detections
still fire.

```bash
python3 -m defenderforge mutate            # deterministic, seed 42
```

Real result on the synthetic suite: **overall resilience 67% (16/24)** —
after the audit upgrade added distributed (per-user / tenant-wide)
aggregation, IP rotation and distributed sources no longer evade
brute-force/password-spray (all four mutated rules now 67%); slow-down and threshold-skimming still evade
count-in-window rules entirely. It even caught a real bug: username casing
split grouping keys (fixed). Synthetic lab measurement, not real-world
efficacy — see [docs/mutation-testing.md](docs/mutation-testing.md).

## 🧰 Also in the box

- **IOC matching** (`analyze --iocs`): IP/domain/hash threat-intel lists (JSON/CSV)
- **Incident grouping** with dedup + suppression rules, timelines (`incidents`)
- **STIX 2.1 export** + standalone **HTML incident report** (print-ready)
- **Sentinel cost estimator** (`cost --events-per-day N`, assumptions labeled)
- **MITRE coverage score**: 8/14 tactics (57%) — `coverage` CLI + dashboard
- **OpenAPI** spec + `/api/docs`, **FR/EN** dashboard toggle, **plugin loader**
  for custom detections, GitHub Pages static demo export

## 📚 Documentation

- [Architecture](docs/architecture.md) · [Detections](docs/detections.md) ·
  [Deploy to Azure](docs/deploy-azure.md) · [Interview guide](docs/interview-guide.md) · [Detection-as-Code](docs/detection-as-code.md) · [Mutation testing](docs/mutation-testing.md) · [Plugins](docs/plugins.md) · [Audit report](docs/audit-report.md) · [Defense guide](docs/defense-guide.md)
- [Examples & schema](examples/README.md) · [Changelog](CHANGELOG.md) ·
  [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## ⚠️ Limitations (assumed, not hidden)

- Lab project: artifacts not deployed to a production tenant; validate Bicep
  with `az bicep build`, KQL in your workspace, policies in audit mode first.
- Sentinel/Log Analytics ingestion costs money — see cost warnings in
  [docs/deploy-azure.md](docs/deploy-azure.md) before deploying anything.
- Python engine is batch/file-based, not a real-time stream processor.
- `tokenId`/`sessionId` in the synthetic dataset is a documented stand-in for
  session correlation; real token-replay detection needs Conditional Access /
  token binding signals.
- Dashboard authentication is opt-in: set `DEFENDERFORGE_DASHBOARD_TOKEN`
  and every route except `/health` requires `Authorization: Bearer <token>`
  (or `?token=`, prefer the header — query strings land in logs). When the
  variable is unset the dashboard is open and prints a startup warning —
  trusted network / localhost only in that mode. No RBAC/multi-user yet.

## 🧪 Quality measurements (measured, not claimed)

- **241 automated tests**, all passing (`python3 -m unittest discover -s tests`).
- **88% line coverage** of the `defenderforge` package (2,210 statements,
  271 missed), measured 2026-12-27 with coverage.py 7.18.1:
  `coverage run --source=defenderforge -m unittest discover -s tests && coverage report`.
  Weakest module: `cli.py` (61%); detection engine 96%, dashboard 90%.
- **Bandit** (medium+): clean — `bandit -r defenderforge/ -ll -c .bandit.yaml`
  exits 0 locally (3 low findings triaged in
  [docs/security-scanning.md](docs/security-scanning.md)).
- CI also runs **Checkov** (IaC, SARIF), **Gitleaks** (secrets, full history)
  and **CodeQL**; all GitHub Actions are pinned to full commit SHAs and the
  Docker base image to a verified digest.

## 🗺️ Roadmap

- [ ] ARM/Bicep deployment of Sentinel analytics rules from the KQL pack
- [ ] Defender XDR advanced hunting (KQL) variants
- [ ] Conditional Access policy pack (JSON) with report-only guidance
- [ ] Real-time ingestion via Event Hub + Azure Functions
- [x] Token authentication on the dashboard (`DEFENDERFORGE_DASHBOARD_TOKEN`)
- [ ] RBAC / multi-user on the dashboard

## 🇫🇷 Résumé en français

DefenderForge est un laboratoire de **détection Microsoft** : moteur Python
d'analyse des journaux de connexion **Entra ID** (voyage impossible, fatigue
MFA, password spray, authentification legacy, rejeu de token…), pack de
**12 requêtes KQL** pour Microsoft Sentinel, règles **Sigma**, infrastructure
**Bicep et Terraform** durcie (Log Analytics, Sentinel, Key Vault, Storage,
NSG), **Azure Policy**, playbook **SOAR** Logic Apps, scripts **PowerShell**
Microsoft Graph en lecture seule, scénarios d'entraînement défensifs et
dashboard local. Données de démonstration synthétiques, aucun déploiement réel
revendiqué, 241 tests automatisés, couverture de lignes mesurée à 88 %.

## License

MIT — see [LICENSE](LICENSE).
