# Security scanning — what runs, what was verified, what is CI-only

DefenderForge scans itself the way it asks client tenants to be scanned.
Honest status per tool: **verified locally** means it was actually run in
the development VM on 2026-12-27; **CI-only** means the workflow exists but
the tool could not run locally (not installed), so its first real result
comes from GitHub Actions.

## Bandit — verified locally ✅

```bash
pip install "bandit==1.9.4"
bandit -r defenderforge/ -ll -c .bandit.yaml   # medium+ gate, exits 0
```

First run found 2 medium findings, both **B310 (urlopen)** in
`graph_ingest.py`. Fix, not suppression-only: `_validate_url()` now enforces
HTTPS + a Microsoft host allowlist (`graph.microsoft.com`,
`login.microsoftonline.com`) before any `urlopen`, with unit tests; the
remaining `# nosec B310` comments point at that validation.

3 low findings remain, triaged as false positives / accepted:

| ID | Where | Triage |
|---|---|---|
| B105 | `dashboard.py` env-var name `DEFENDERFORGE_DASHBOARD_TOKEN` | Not a password — the *name* of the env var holding it |
| B105 | `graph_ingest.py` token URL template | URL path contains "token"; no credential in code |
| B311 | `mutation.py` `random` | Synthetic adversary-variant generation with fixed seeds; not cryptographic use |

## Gitleaks — CI-only

`.github/workflows/security.yml` runs `gitleaks-action` (SHA-pinned) with
`fetch-depth: 0` so secrets in git history are caught, not just the working
tree. Gitleaks was not installed in the VM, so no local run is claimed. A
manual grep for common secret patterns (GitHub/AWS/Stripe keys, private-key
headers) was clean except a detection regex in the test suite.

## Checkov — CI-only, soft-fail rollout

`.github/workflows/checkov.yml` scans Terraform, Bicep, Dockerfile and
GitHub Actions (`.checkov.yaml`), uploading SARIF to the GitHub Security
tab. Checkov was not installed in the VM, so no local result is claimed and
the workflow starts with `soft_fail: true`: findings are reported without
blocking merges.

Tightening plan (do not skip steps):

1. Let the first CI run complete; triage findings in the Security tab.
2. Fix real misconfigurations; suppress accepted ones inline with
   `#checkov:skip=CKV_...:reason` (justification reviewed in the PR).
3. Optionally commit a baseline: `checkov -d . --create-baseline`.
4. Set `soft_fail: false` so new findings fail the build.

No Prisma/Bridgecrew API key is configured: results stay in GitHub.

## CodeQL — CI (existing)

Python analysis on push/PR + weekly, SARIF to the Security tab.

## Supply-chain pinning

- All GitHub Actions in every workflow are pinned to **full commit SHAs**
  with version comments (resolved via `git ls-remote` on 2026-12-27).
  Dependabot (github-actions ecosystem) proposes updates.
- Docker base image is **digest-pinned**:
  `python:3.12-slim@sha256:df5f43…` — digest verified against the
  registry-1.docker.io manifest HEAD for `python:3.12-slim` on 2026-12-27.
  Dependabot (docker ecosystem) proposes digest updates weekly.

## Dashboard authentication

Opt-in token auth: set `DEFENDERFORGE_DASHBOARD_TOKEN`; every route except
`/health` (container healthcheck, exposes no data) then requires
`Authorization: Bearer <token>` or `?token=<token>`, compared in constant
time (`hmac.compare_digest`). Prefer the header — query strings end up in
logs and browser history. When the variable is unset the dashboard is open
and prints a startup warning: localhost / trusted network only. This is a
single shared token, not RBAC or multi-user auth.
