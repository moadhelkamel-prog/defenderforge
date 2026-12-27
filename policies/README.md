# DefenderForge — Azure Policy Definitions

Custom Azure Policy definitions that guard the same misconfigurations the KQL detections
watch for: prevent with policy, detect with Sentinel. **Lab definitions** — they have not
been assigned in a production tenant by this project. **Always test in Audit mode first**
(see below) before enforcing `Deny`, or you may block legitimate deployments.

## Policies

| File | Display name | Effect (default) | Mode | Category |
|---|---|---|---|---|
| `deny-public-blob-access.json` | Deny public blob access on storage accounts | `Audit` (set `Deny` to enforce) | Indexed | Storage |
| `require-https-storage.json` | Require HTTPS-only and TLS 1.2+ on storage accounts | `Audit` (set `Deny` to enforce) | Indexed | Storage |
| `deny-rdp-from-internet.json` | Deny RDP (3389) and SSH (22) from the internet in NSG rules | `Audit` (set `Deny` to enforce) | Indexed | Network |
| `require-diagnostic-settings.json` | Audit Key Vaults without diagnostic settings | `AuditIfNotExists` | Indexed | Monitoring |

Every definition carries an `effect` parameter whose **default is `Audit`**, so
assigning a policy without parameters can never block deployments by surprise: run as
`Audit` while you measure impact, then switch to `Deny` explicitly at assignment time
without editing the definition. The RDP/SSH policy matches exact ports and wildcard
ports, but not a port *range* that merely contains 3389/22 (e.g. `3380-3390`) —
review ranges manually. The diagnostic-settings policy is audit-only by design: missing diagnostics
should be visible, not block vault creation (pair it with a separate `DeployIfNotExists`
remediation policy if you want auto-configuration).

## Assign via CLI

Replace `<subscription-id>` / `<resource-group>` with your own values — placeholders only,
no real IDs are stored in this repo.

```bash
# 1. Create the definition (repeat per file; --rules takes the policyRule object,
#    so extract it, or create the definition in the portal from the full JSON)
az policy definition create \
  --name defenderforge-deny-public-blob-access \
  --display-name "DefenderForge - Deny public blob access on storage accounts" \
  --description "Denies storage accounts with allowBlobPublicAccess = true." \
  --mode Indexed \
  --rules @<(python3 -c "import json;print(json.dumps(json.load(open('policies/deny-public-blob-access.json'))['properties']['policyRule']))") \
  --params @<(python3 -c "import json;print(json.dumps(json.load(open('policies/deny-public-blob-access.json'))['properties']['parameters']))")

# 2. Assign in AUDIT mode first, scoped to a test resource group
az policy assignment create \
  --name defenderforge-deny-public-blob-access-audit \
  --policy defenderforge-deny-public-blob-access \
  --scope /subscriptions/<subscription-id>/resourceGroups/<resource-group> \
  --params '{"effect": {"value": "Audit"}}'

# 3. Review compliance, fix or exempt legitimate resources, then re-assign with Deny
az policy assignment create \
  --name defenderforge-deny-public-blob-access-deny \
  --policy defenderforge-deny-public-blob-access \
  --scope /subscriptions/<subscription-id>/resourceGroups/<resource-group> \
  --params '{"effect": {"value": "Deny"}}'
```

## Assign via portal

Azure Portal → **Policy** → **Definitions** → **+ Policy definition**: paste the
`displayName`, `description`, `parameters`, and `policyRule` from the JSON file, choose
category from `metadata.category`, save. Then **Assignments** → **Assign policy**, pick the
definition and scope, and set the `effect` parameter to `Audit` for the first run.

## Notes

- **Audit first, always.** Run each policy as `Audit` (or `AuditIfNotExists`) for at least
  one change cycle, review non-compliant resources, and only then enforce `Deny`.
- **Exemptions:** intentionally public storage (static websites) should get a scoped policy
  exemption with an expiry and a written justification — not a weakened definition.
- **Scope deliberately:** start at a lab resource group, then a management group, never
  straight to the whole tenant.
- **Pair with detections:** policy prevents new violations; `detections/07`–`08` catch
  changes made before the policy existed or outside its scope.
- Aliases in `policyRule.field` follow Azure Policy alias naming; verify against
  `az policy alias list` for your provider versions if a definition is rejected.
