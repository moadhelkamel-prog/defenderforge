# DefenderForge — Client Deployment Runbook & Production-Readiness Checklist

> Status today: **lab / pre-production**. The detection engine is tested
> (228+ tests, synthetic data). Graph ingestion is implemented and
> mock-tested but has **not yet run against a real tenant**. Nothing in
> this document means "production-ready" until every ☐ below is checked
> in a real test tenant, then a pilot client tenant.

## 1. What a client deployment looks like

DefenderForge complements Microsoft Sentinel/Defender — it does not
replace them. Two deployment shapes:

| Shape | What runs where | When |
|---|---|---|
| A. Sentinel-native | KQL analytics rules + Logic Apps playbook in the client's Azure tenant (Bicep/Terraform in this repo) | Client already has Sentinel |
| B. Lightweight service | Python engine + Graph ingestion on a small VM/container, dashboard/API, scheduled runs | PME without Sentinel/SOC |

## 2. Prerequisites (client tenant)

- Microsoft Entra ID **P1 or P2** licences (sign-in log API access and
  retention; free tier retention is very short). Verify current Microsoft
  licensing terms before quoting a client.
- Global Administrator (or Privileged Role Administrator + Application
  Administrator) to grant **admin consent**.
- App registration with **application** permission `AuditLog.Read.All`
  (read-only). No write permissions. No user-delegated tokens.
- Client secret or, preferably, **certificate credential** stored in
  Azure Key Vault / the host secret store — never in code, git, or chat.
  Set a rotation calendar (secret expiry = silent outage).
- For Shape A: Azure subscription, resource group, Log Analytics +
  Sentinel onboarding, budget alert. Ingestion is billed per GB —
  estimate with `defenderforge cost` and label figures as estimates.

## 3. Deployment steps (Shape B)

1. Create the app registration, grant `AuditLog.Read.All`, admin-consent.
2. Store `DEFENDERFORGE_TENANT_ID / _CLIENT_ID / _CLIENT_SECRET` in the
   secret store; inject as environment variables at runtime only.
3. Deploy the container (`Dockerfile`) behind HTTPS with authentication
   in front of the dashboard (the built-in dashboard has **no auth** —
   never expose it directly to the internet).
4. Schedule ingestion (e.g. every 15–60 min) with `since` watermarking;
   persist detections in SQLite (single-node) or migrate to Postgres for
   multi-client hosting.
5. Tune thresholds per client for 2 weeks in "report-only" mode before
   alerting anyone; record false positives and adjust `DetectionConfig`.
6. Wire alerting (email/Teams/Telegram) with severity routing; keep any
   destructive response action (account disable) **disabled** until the
   client signs off in writing.

## 4. Production-readiness checklist

- ☐ Validated against a real test tenant (Graph ingestion, KQL rules,
  Bicep/Terraform apply, Logic Apps run) — currently mock/static only.
- ☐ Dashboard authentication + TLS + rate limiting in front.
- ☐ Secrets in Key Vault/secret store, rotation procedure tested.
- ☐ Data protection: sign-in logs are personal data — DPA with client,
  retention policy, GDPR / Moroccan loi 09-08 analysis, data residency.
- ☐ Monitoring of the monitor: ingestion failure alerts, heartbeat,
  backup/restore of the detection DB.
- ☐ Load/edge testing on real-volume logs (throttling: Graph 429s,
  pagination, clock skew, missing fields).
- ☐ Incident-response SLA defined: who is paged, response times,
  escalation, out-of-hours coverage — or explicitly "business hours".
- ☐ Support process: ticketing, updates, versioning, rollback.
- ☐ Legal: contract, liability limits (a missed detection ≠ guarantee),
  insurance, invoicing/tax status.
- ☐ Security review of this codebase by a second pair of eyes + CodeQL
  clean + dependency policy (currently stdlib-only, which helps).

## 5. Costs to warn the client about (estimates, verify before quoting)

- Entra ID P1/P2 per-user licensing (often already owned via M365 E3/E5).
- Sentinel/Log Analytics ingestion + retention per GB (Shape A).
- Small VM/container hosting (Shape B) + your service fee.
- Your time: onboarding, tuning, monthly reporting.
