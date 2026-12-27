# DefenderForge v1.1.0 — audit upgrade

A Microsoft identity-security detection-engineering lab, audited like an
examiner would — then fixed, not hidden. Lab project with synthetic data:
not deployed to a production tenant, not a sellable product yet, and a
complement to Microsoft Sentinel/Defender, not a replacement.

## Highlights

- **Full technical audit** (`docs/audit-report.md`) with root-cause fixes:
  legacy-auth aggregation (demo is now 8 detection events from 8 rules —
  the duplicate-row bug is gone), severity-table corrections, MITRE
  token-replay mapping corrected to T1550.001 / TA0005 Defense Evasion.
- **Stronger detection engine**: distributed brute-force (per-user,
  IP-rotation-proof) and tenant-wide password-spray aggregation;
  mutation resilience **50% → 67% (16/24)**. Slow-down and
  threshold-skimming still evade count-in-window rules — stated honestly.
- **Detection-as-Code**: one spec → Sentinel KQL + Sigma + Python, with
  CI drift gate and threshold-equivalence tests (full semantic equivalence
  is explicitly not claimed).
- **Microsoft Graph ingestion** (`graph_ingest.py`): read-only sign-in log
  fetch, env-only credentials, pagination cap, HTTPS + Microsoft host
  allowlist. Mock-tested only — never run against a real tenant.
- **Azure hardening**: Key Vault/Storage public network access disabled,
  NSG tightened, Azure Policy audit-first, Terraform/Bicep parity.
  Bicep/Terraform/KQL/PowerShell are not compiled or deployed in this lab.
- **PFE defense guide** (`docs/defense-guide.md`): architecture, per-component
  how/why/tested, 20 jury Q&A.

## Post-release hardening (included on main)

- Dashboard token auth (`DEFENDERFORGE_DASHBOARD_TOKEN`).
- CI security gates: Checkov (IaC, SARIF, soft-fail rollout), Gitleaks
  (secrets, full history), Bandit medium+ (clean), CodeQL.
- Supply chain: GitHub Actions pinned to full commit SHAs, Docker base
  image digest-pinned.

## Measured numbers

- **241 automated tests**, all passing.
- **88% line coverage** of the `defenderforge` package (coverage.py,
  2,210 statements / 271 missed).
- Demo: 42 synthetic events → 8 detections (2 critical, 4 high, 2 medium).
- MITRE ATT&CK breadth: 8/14 tactics (57%) — indicator, not production
  coverage.

## Known limitations

Synthetic data only; Graph/KQL/Bicep/Terraform/PowerShell never executed
against a real tenant or their CLIs in this lab; dashboard auth is a single
shared token (no RBAC); no false-positive measurement on real telemetry.

**Author:** Moadh EL KAMEL · https://github.com/moadhelkamel-prog/defenderforge
