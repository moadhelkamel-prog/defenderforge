# Changelog

## Unreleased — hardening (post v1.1.0)

- Dashboard token auth (`DEFENDERFORGE_DASHBOARD_TOKEN`, Bearer/`?token=`,
  constant-time compare; `/health` stays open; warning when unset).
- CI: Checkov IaC scan (SARIF, soft-fail rollout), Gitleaks secret scan
  (full history), Bandit medium+ gate (clean locally).
- Supply chain: all GitHub Actions pinned to full commit SHAs; Docker base
  image digest-pinned (verified against the registry).
- Graph ingestion: HTTPS + Microsoft host allowlist validated before
  `urlopen` (Bandit B310).
- 241 tests (was 232); measured line coverage 88% (coverage.py).
- Version strings aligned to 1.1.0 (`pyproject.toml`, `__init__.py`).

## v1.1.0 — 2026-12-27 (audit upgrade)

Full technical audit (docs/audit-report.md) + fixes, all numbers re-measured:

- Legacy-auth aggregated per user+IP/window: demo is now 8 detection
  events from 8 rules (was 9, duplicate legacy-auth rows).
- Distributed brute-force (per-user) and password-spray (tenant-wide)
  aggregation: mutation resilience 50% (12/24) -> 67% (16/24).
  Slow-down and threshold-skimming still evade count-in-window rules.
- Success-after-failures dedup + same-IP severity; DetectionConfig
  validation; parser hardening (coordinate ranges, bool error codes).
- 232 tests (was 215), incl. Detection-as-Code threshold-equivalence tests.
- Screenshots and static demo regenerated from real demo data.
- Added docs/audit-report.md and docs/defense-guide.md (PFE defense).

## v1.0.0 — 2026-12-27

Initial release of DefenderForge, a Microsoft detection-engineering lab.

- Entra ID sign-in detection engine (Python, stdlib only): 8 MITRE-mapped
  rules, SQLite storage, JSON/CSV reports, dark dashboard + JSON API, CLI.
- Microsoft Sentinel KQL pack: 12 analytics queries with tuning notes.
- Sigma rule pack mirroring the identity detections.
- MITRE ATT&CK Navigator layer.
- Bicep infrastructure (Log Analytics, Sentinel, Key Vault, Storage, NSG,
  diagnostics) and Terraform alternative.
- Azure Policy guardrails (4 definitions).
- Logic Apps SOAR playbook template (account-disable step disabled).
- Read-only PowerShell Microsoft Graph hunting scripts.
- Defensive lab scenarios: MFA fatigue, password spray, token theft.
- Synthetic demo dataset (42 events, 9 detections), 215 automated tests, CI.
- Detection-as-Code compiler (spec → KQL/Sigma/Python, CI drift gate), detection mutation testing, IOC matching, STIX 2.1 export, incident grouping, HTML reports, cost estimator, coverage score, OpenAPI, FR/EN dashboard, plugins.
