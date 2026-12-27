# DefenderForge — Azure Infrastructure (Bicep)

Lab Bicep templates that stand up the Azure side of DefenderForge: a Log Analytics
workspace with Microsoft Sentinel enabled, a hardened Key Vault and storage account, an
NSG, and diagnostic settings shipping logs into the workspace for the KQL detections in
[`../detections/`](../detections/).

> **Honest status:** this is a lab / portfolio toolkit. These templates have **not** been
> deployed to a production tenant by this project, and the `az` / `bicep` CLI is **not
> available in the build VM**, so they are **not compiled in CI** — validate locally with
> `az bicep build --file infra/main.bicep` and a `--what-if` deployment before applying.

## What it deploys

| Module | Resource | Notes |
|---|---|---|
| `modules/log-analytics.bicep` | `Microsoft.OperationalInsights/workspaces` (2023-09-01) | `PerGB2018`, 30-day retention by default |
| `modules/sentinel.bicep` | `Microsoft.SecurityInsights/onboardingStates` (2024-03-01) | Enables Sentinel on the workspace |
| `modules/key-vault.bicep` | `Microsoft.KeyVault/vaults` (2023-07-01) | RBAC auth, purge protection, soft delete, deny-by-default ACLs |
| `modules/storage.bicep` | `Microsoft.Storage/storageAccounts` (2023-05-01) | No public blob access, TLS 1.2, HTTPS only, encryption, deny-by-default ACLs |
| `modules/nsg.bicep` | `Microsoft.Network/networkSecurityGroups` (2023-09-01) | Allow 443, explicit deny-all inbound (priority 4096) |
| `modules/diagnostics.bicep` | `Microsoft.Insights/diagnosticSettings` (2021-05-01-preview) | Key Vault + Storage blob logs → Log Analytics |

`main.bicep` (resource-group scope) composes the modules and outputs the workspace
name/ID, Key Vault name, storage account name, and NSG name. Globally-unique names get a
deterministic suffix from `uniqueString(resourceGroup().id)` — no real tenant IDs, secrets,
or account names are hardcoded anywhere.

## Architecture

```
Entra ID ──(SigninLogs / AuditLogs)──┐
Azure Activity ──────────────────────┤
Key Vault ──(diagnostics)────────────┼──► Log Analytics ──► Microsoft Sentinel
Storage (blob) ──(diagnostics)───────┘        workspace        (KQL detections)
NSG (allow 443 / deny all inbound) — standalone, attach to a subnet/NIC as needed
```

## Prerequisites

- An Azure subscription you are allowed to experiment in, with rights to create resource
  groups and assign roles (Key Vault RBAC assignments are a separate, deliberate step —
  this template intentionally grants nobody data-plane access).
- Azure CLI with the Bicep extension: `az bicep install` / `az bicep upgrade`.
- Awareness of the cost warning below.

## Deploy

```bash
# 0. Validate / compile first (not done in CI for this repo)
az bicep build --file infra/main.bicep

# 1. Create the lab resource group
az group create --name rg-defenderforge-lab --location westeurope

# 2. Preview exactly what will change
az deployment group what-if \
  --resource-group rg-defenderforge-lab \
  --template-file infra/main.bicep \
  --parameters @infra/main.parameters.json

# 3. Deploy
az deployment group create \
  --resource-group rg-defenderforge-lab \
  --template-file infra/main.bicep \
  --parameters @infra/main.parameters.json
```

Defaults in `main.parameters.json` are safe placeholders: `westeurope`, name prefix
`defenderforge`, 30-day retention, `PerGB2018`, no daily cap. For a cost-bounded lab,
consider setting `dailyQuotaGb` (e.g. `1`) — ingestion stops for the day once the cap is
hit, which protects the budget but creates a detection blind spot.

## ⚠️ Cost warning

**Microsoft Sentinel and Log Analytics are billed, and a forgotten lab workspace keeps
billing.**

- **Ingestion:** pay-per-GB (`PerGB2018`) for data sent to the workspace, plus Sentinel
  analysis charges on ingested data. Sign-in/audit logs and diagnostic logs are the main
  drivers; volume depends entirely on tenant size and which connectors you enable.
- **Retention:** interactive retention beyond the included period and archive/search jobs
  add cost; longer `retentionInDays` = higher bill.
- **Other resources:** Key Vault operations, storage capacity/transactions, and any VM you
  later attach the NSG to are billed separately (small at lab scale, not zero).
- Estimate before deploying with the [Azure Pricing Calculator](https://azure.microsoft.com/pricing/calculator/)
  using your expected GB/day, set a budget alert on the resource group, and tear the lab
  down when finished (below). Prices vary by region — no figures are quoted here because
  they would go stale.

## Security choices explained

- **Key Vault:** RBAC authorization instead of access policies (auditable, least-privilege
  roles like *Key Vault Secrets User*); purge protection + 90-day soft delete so a deleted
  vault/secret cannot be permanently destroyed immediately; network ACLs deny by default
  with `AzureServices` bypass (add your IP/VNet rules deliberately to use it).
- **Storage:** `allowBlobPublicAccess: false` (the setting detection 08 watches),
  `allowSharedKeyAccess: false` (force Entra ID auth), `minimumTlsVersion: TLS1_2`,
  HTTPS-only, Microsoft-managed encryption at rest, deny-by-default network ACLs.
- **NSG:** only 443 inbound is allowed; an explicit deny-all at priority 4096 documents
  intent and blocks RDP/SSH from the internet even if a broader allow is added carelessly
  at a lower priority number — review any new allow rule against `policies/deny-rdp-from-internet.json`.
- **Diagnostics:** Key Vault audit + storage blob audit logs go to the workspace so
  detections (e.g. secret-access spike) have data. Only audit categories are enabled to
  limit ingestion cost.
- **No secrets in templates:** no passwords, keys, connection strings, or tenant IDs.
  The Key Vault tenant defaults to `tenant().tenantId` at deploy time.

## Teardown

```bash
# Deletes everything in the lab resource group. Irreversible — check the name twice.
az group delete --name rg-defenderforge-lab --yes --no-wait
```

Note: the Key Vault has purge protection, so after deletion it remains soft-deleted (and
its name reserved) until the retention period expires; that is by design. Sentinel data in
the workspace is deleted with the workspace — export anything you need first.
