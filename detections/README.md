# DefenderForge — Microsoft Sentinel KQL Detection Pack

Production-style KQL detections for Microsoft Sentinel, written as a **lab / portfolio
toolkit**. These queries have **not** been deployed to a production tenant by this project;
validate every query against your own tenant's data (column names and audit shapes can vary
by connector version and licensing) before enabling alerting.

## Index

| File | Name | MITRE ATT&CK | Severity | Tables |
|---|---|---|---|---|
| `01-impossible-travel.kql` | Impossible Travel | T1078 Valid Accounts | High | `SigninLogs` |
| `02-mfa-fatigue.kql` | MFA Fatigue | T1621 MFA Request Generation | High | `SigninLogs` |
| `03-password-spray.kql` | Password Spray | T1110.003 Password Spraying | High | `SigninLogs` |
| `04-legacy-authentication.kql` | Legacy Authentication | T1078 Valid Accounts | Medium | `SigninLogs` |
| `05-privilege-role-assignment.kql` | Sensitive Role Assignment | T1098 Account Manipulation | High | `AuditLogs` |
| `06-keyvault-secret-access-spike.kql` | Key Vault Secret Access Spike | T1552.001 / T1528 | High | `AzureDiagnostics` |
| `07-nsg-rule-change.kql` | NSG Rule Change | T1562.004 Impair Defenses: Firewall | Medium | `AzureActivity` |
| `08-storage-public-access-enabled.kql` | Storage Public Access Enabled | T1530 Data from Cloud Storage | High | `AzureActivity` |
| `09-vm-script-extension-execution.kql` | VM Script Extension Execution | T1059 Command and Scripting Interpreter | High | `AzureActivity` |
| `10-conditional-access-policy-change.kql` | Conditional Access Policy Change | T1562.001 Impair Defenses | High | `AuditLogs` |
| `11-brute-force-success-after-failures.kql` | Brute Force Success After Failures | T1110 Brute Force | High | `SigninLogs` |
| `12-risky-signin-success.kql` | High-Risk Sign-in Succeeded | T1078 Valid Accounts | High | `SigninLogs` |

Each file's header documents description, MITRE mapping, severity, required
tables/connectors, and false-positive / tuning notes. Thresholds are `let` variables at the
top of each query so they can be tuned without editing the query body. Final projections
normalise on `TimeGenerated`, `Account`, `IPAddress`, `Severity`, and `Description` so the
rules can feed a consistent incident format.

## Prerequisites (connectors)

- **Microsoft Entra ID** connector → `SigninLogs`, `AuditLogs`
  (risk fields in rule 12 require Entra ID P2 / ID Protection).
- **Azure Activity** connector → `AzureActivity`.
- **Key Vault diagnostic settings** → `AzureDiagnostics`
  (see `../infra/modules/diagnostics.bicep` in this repo for a lab example).

> **Cost warning:** Sentinel / Log Analytics ingestion and retention are billed per GB.
> Sign-in and audit logs are usually the largest sources. Start with a short retention
> (e.g. 30 days), measure daily ingestion in the workspace *Usage and estimated costs*
> blade, and set a daily cap / commitment tier deliberately — do not leave a lab workspace
> ingesting production volume unattended.

## Deploying as Sentinel analytics rules

### Portal (manual, good for testing one rule)

1. Microsoft Sentinel → your workspace → **Analytics** → **Create** → **Scheduled query rule**.
2. Paste the KQL, set name/severity from the file header, map MITRE tactic/technique.
3. Set query scheduling to match the lookback (e.g. run every 1 h, look back 1 d for the
   `ago(1d)` rules; rule 01 uses 14 d — schedule it less frequently or shorten the lookback).
4. Configure entity mapping: `Account` → Account, `IPAddress` → IP.
5. Test with **View query results** / simulate before enabling incident creation.

### ARM / Bicep (repeatable)

Scheduled rules are `Microsoft.SecurityInsights/alertRules` resources
(`kind: Scheduled`) scoped to the Log Analytics workspace. A minimal ARM fragment:

```json
{
  "type": "Microsoft.SecurityInsights/alertRules",
  "apiVersion": "2024-03-01",
  "name": "<workspaceName>/<ruleGuid>",
  "kind": "Scheduled",
  "properties": {
    "displayName": "DefenderForge - MFA Fatigue",
    "severity": "High",
    "enabled": true,
    "query": "<contents of 02-mfa-fatigue.kql>",
    "queryFrequency": "PT1H",
    "queryPeriod": "P1D",
    "triggerOperator": "GreaterThan",
    "triggerThreshold": 0,
    "suppressionEnabled": false,
    "tactics": ["CredentialAccess"],
    "techniques": ["T1621"]
  }
}
```

Replace `<workspaceName>` / `<ruleGuid>` with your own values (generate a fresh GUID per
rule). Keep the `.kql` files as the source of truth and generate the ARM/Bicep from them in
CI rather than editing deployed rules by hand. This repo does not ship a compiled ARM
template for the rules — the fragment above is illustrative, not a deployment claim.

## Tuning guidance

1. **Baseline first:** run each query as a hunt for 7–14 days before enabling incidents.
   Record normal volumes per user/IP/caller.
2. **Allowlist deliberately:** VPN egress, deployment service principals, approved public
   storage accounts, and break-glass accounts — in the `let` variables / allowlist arrays,
   with a comment saying why.
3. **Thresholds:** spray/MFA-fatigue/Key Vault thresholds are starting points, not universal
   constants. Small tenants can go lower; large tenants usually need higher values plus
   suppression/grouping by entity.
4. **Correlate:** a single medium rule is a lead; chains (spray → MFA fatigue → success →
   role assignment) are incidents. Use Sentinel incident grouping by account/IP.
5. **Review quarterly:** legacy-auth and Conditional Access rules should trend toward
   silence as controls mature; if they don't, that's a finding, not a tuning problem.
