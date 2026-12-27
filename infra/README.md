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
| `modules/key-vault.bicep` | `Microsoft.KeyVault/vaults` (2023-07-01) | RBAC auth, purge protection, soft delete, public network access disabled, deny-by-default ACLs |
| `modules/storage.bicep` | `Microsoft.Storage/storageAccounts` (2023-05-01) | No public blob access, no shared keys, TLS 1.2, HTTPS only, encryption, blob soft delete, public network access disabled |
| `modules/nsg.bicep` | `Microsoft.Network/networkSecurityGroups` (2023-09-01) | Allow 443 from `VirtualNetwork` only by default, explicit deny-all inbound (priority 4096) |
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
`defenderforge`, 30-day retention, `PerGB2018`, and a **1 GB/day ingestion cap**
(`dailyQuotaGb: 1`, matching `terraform/`) so a forgotten lab cannot run up an
unbounded bill. Ingestion stops for the day once the cap is hit, which protects the
budget but creates a detection blind spot — raise it deliberately, or set `-1` for no
cap, only when you accept the cost. The NSG allows 443 from `VirtualNetwork` only
(`allowedHttpsSourcePrefix`); widen it to a specific CIDR explicitly if needed.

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
  roles like *Key Vault Secrets User* — this template grants nobody data-plane access);
  purge protection + 90-day soft delete so a deleted vault/secret cannot be permanently
  destroyed immediately; **public network access disabled** and network ACLs deny by
  default, so data-plane use needs a private endpoint or a deliberate, temporary
  exception that you revert afterwards.
- **Storage:** `allowBlobPublicAccess: false` (the setting detection 08 watches),
  `allowSharedKeyAccess: false` (force Entra ID auth), `defaultToOAuthAuthentication`,
  no cross-tenant replication, `minimumTlsVersion: TLS1_2`, HTTPS-only,
  Microsoft-managed encryption at rest, 7-day blob/container soft delete, **public
  network access disabled** with deny-by-default network ACLs.
- **NSG:** only 443 inbound is allowed, and only from `VirtualNetwork` by default
  (`allowedHttpsSourcePrefix`) so attaching the NSG never exposes a service to the
  internet by accident; an explicit deny-all at priority 4096 documents
  intent and blocks RDP/SSH from the internet even if a broader allow is added carelessly
  at a lower priority number — review any new allow rule against `policies/deny-rdp-from-internet.json`.
- **Diagnostics:** Key Vault audit + storage blob audit logs go to the workspace so
  detections (e.g. secret-access spike) have data. Only audit categories are enabled to
  limit ingestion cost.
- **No secrets in templates:** no passwords, keys, connection strings, or tenant IDs.
  The Key Vault tenant defaults to `tenant().tenantId` at deploy time.

## Security decisions (audit notes)

Deliberate choices and known limits, kept in sync between `infra/` (Bicep) and
`terraform/` — change both together:

- **Bicep/Terraform parity:** same hardened defaults in both (RBAC-only Key Vault with
  purge protection, public network access disabled on vault + storage, no shared keys,
  TLS 1.2+, 30-day retention, 1 GB/day ingestion cap, NSG 443-from-`VirtualNetwork`
  plus deny-all, Key Vault + storage-blob diagnostic settings to the workspace).
- **Log Analytics public ingestion/query stay enabled** in both templates: Sentinel
  data connectors need them without an Azure Monitor Private Link Scope. Disable them
  only behind AMPLS/private endpoints. Resource-permission log access is on; local
  (shared-key) authentication is left enabled for connector compatibility — disabling
  it is a deliberate, tested step, not a default here.
- **No RBAC assignments are created** by either template (least privilege): grant
  data-plane roles such as *Key Vault Secrets User* / *Storage Blob Data Reader*
  separately, scoped to the resource, to named identities only.
- **Azure Policy defaults to `Audit`** (`../policies/`): measure impact first, then set
  `effect=Deny` explicitly at assignment. The RDP/SSH policy does not match a port
  *range* that merely contains 3389/22 — review ranges manually.
- **SOAR playbook deploys `Disabled`** with its destructive account-disable branch
  gated off (`enableAccountDisable=false`); enable only after authorising connections
  and verifying each action in a lab workspace.
- **CI/Docker pinning:** GitHub Actions are pinned to major-version tags and the Docker
  base image to a minor-version tag, with Dependabot watching both. Full commit-SHA /
  image-digest pinning is stronger, but those values must be verified against GitHub /
  the registry at pin time — they are intentionally not copied unverified here.
- **Not compiled in this repo's environment:** no `az`/`bicep`, `terraform`, `pwsh`, or
  `docker` CLI was available where these templates were authored/audited, so Bicep,
  Terraform, PowerShell, and the image build still need a local validate/plan/parse/
  build before first use.

## Teardown

```bash
# Deletes everything in the lab resource group. Irreversible — check the name twice.
az group delete --name rg-defenderforge-lab --yes --no-wait
```

Note: the Key Vault has purge protection, so after deletion it remains soft-deleted (and
its name reserved) until the retention period expires; that is by design. Sentinel data in
the workspace is deleted with the workspace — export anything you need first.
