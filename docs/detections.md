# Detections reference

## Python engine rules (Entra ID sign-ins)

| Rule | Logic (defaults) | MITRE | Severity | False positives |
|---|---|---|---|---|
| impossible-travel | 2 successes, >500 km, implied speed >900 km/h | T1078 | High | VPN exit nodes, mobile carrier NAT |
| mfa-fatigue | ≥5 MFA denied/failed prompts / user / 10 min | T1621 | High | User fumbling phone; tune window |
| password-spray | ≥5 distinct users failing from 1 IP / 30 min | T1110.003 | High | Shared NAT / corporate egress |
| brute-force | ≥8 failures, same user+IP / 15 min | T1110.001 | Medium | Forgotten password after rotation |
| legacy-auth | IMAP/POP3/SMTP/EAS client app, aggregated per user+IP over 60 min (attempts/successes in evidence) | T1078 | Medium if any success, else Low | Old scanners/printers; inventory first |
| risky-signin | Risk medium/high + success, not remediated/dismissed | T1078 | Critical/High | Travel; pair with CA policies |
| token-replay | Same session token, 2 IPs / 60 min | T1550.001 | Critical | IP churn on mobile; synthetic field in lab |
| success-after-failures | Success after ≥5 failures / 30 min | T1110 | High/Medium | User finally remembers password |

Thresholds live in `DetectionConfig` (`defenderforge/detections.py`) and are
unit-tested positive and negative per rule.

## Sentinel KQL pack

12 queries in [`detections/`](../detections/README.md) covering SigninLogs,
AuditLogs, AzureActivity and Key Vault diagnostics, each with MITRE mapping,
severity, required tables and tuning notes in the file header.

## Sigma pack

Portable YAML rules in [`sigma/`](../sigma/) mirroring the identity
detections for use beyond Sentinel.

## MITRE Navigator layer

[`mitre/defenderforge-layer.json`](../mitre/defenderforge-layer.json) —
load in ATT&CK Navigator to visualise coverage.
