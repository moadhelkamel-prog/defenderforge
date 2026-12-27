# Changelog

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
