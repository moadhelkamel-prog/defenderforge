# Security policy

DefenderForge is a defensive lab project. It contains no real tenant data,
no credentials and no offensive tooling; demo data is synthetic.

- Dashboard: no authentication in v1 — run on localhost / trusted networks only.
- PowerShell scripts are read-only; review scopes before running in a tenant.
- SOAR playbook: the account-disable action ships disabled. Enable only with
  an approval process and lab testing.
- Azure artifacts: deploy to a lab subscription first, watch ingestion costs,
  assign policies in audit mode before deny.

Found an issue? Open a GitHub issue with details and reproduction steps.
Please do not include real tenant data in reports.
