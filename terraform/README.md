# Terraform lab landing zone (Sentinel + hardened vault/storage)

Terraform alternative to the Bicep in `../infra/`, for people who prefer
Terraform. It provisions the minimum hardened home for DefenderForge
detections:

- **Log Analytics workspace** (`PerGB2018`, 30-day retention by default,
  1 GB/day ingestion cap) **onboarded to Microsoft Sentinel**
- **Key Vault**: Azure RBAC authorisation, purge protection, 90-day soft
  delete, public network access disabled, network ACLs deny-by-default
- **Storage account**: no public blob access, TLS 1.2 minimum, HTTPS only,
  shared-key auth disabled, public network access disabled, soft delete on
- **NSG**: 443 allowed from `VirtualNetwork` only by default
  (`allowed_https_source_prefix`), explicit deny-all inbound; standalone,
  attach deliberately
- **Diagnostic settings**: Key Vault + storage-blob audit logs into the
  workspace (audit categories only, to limit ingestion cost)

> **Honest status:** this template was authored in an environment **without
> Terraform installed**, so it has **not been `terraform validate`d, planned,
> or applied** against any subscription. It follows the documented
> `azurerm` provider (~> 3.110) resource schemas, but treat the first
> `plan` in your lab as the real test and fix any provider-version drift
> there. Nothing here has touched a real tenant.

## Prerequisites

- Terraform >= 1.5 and the Azure CLI, authenticated to a **lab** subscription
  you are allowed to experiment in: `az login`, then
  `az account set --subscription "<your lab subscription>"`.
- An **existing** resource group (default name `rg-defenderforge-lab`). The
  template looks it up with a data source on purpose — create it yourself so
  location and ownership are deliberate:

  ```bash
  az group create --name rg-defenderforge-lab --location westeurope
  ```

- No subscription/tenant GUIDs are hardcoded anywhere; the provider uses
  your Azure CLI context and the tenant ID is read from
  `azurerm_client_config`.

## Usage

```bash
cd terraform
terraform init
terraform fmt -check
terraform validate
terraform plan \
  -var resource_group_name=rg-defenderforge-lab \
  -var name_prefix=dfforge
# Read the plan. Only then, in your lab:
terraform apply \
  -var resource_group_name=rg-defenderforge-lab \
  -var name_prefix=dfforge
```

Security decisions and Bicep/Terraform parity notes live in
[`../infra/README.md`](../infra/README.md#security-decisions-audit-notes) —
keep the two templates' defaults in sync. The daily ingestion cap is
`daily_quota_gb` (default `1`; `-1` removes it).

After apply: enable the Microsoft Entra ID connector (sign-in + audit logs)
into the workspace, create analytic rules from `../detections/*.kql`, and
optionally attach the playbook from `../playbooks/`. Key Vault and storage
have public network access **disabled**, so data-plane access from your
workstation will fail until you add a private endpoint or a deliberate,
temporary network exception — that friction is the hardening working.

## ⚠️ Cost warning

- **Sentinel / Log Analytics is the cost driver**: ingestion (per GB) plus
  retention. The 1 GB/day cap and 30-day retention are lab guardrails, not
  production sizing. Sign-in logs from a busy tenant can exceed 1 GB/day —
  the cap will then drop data, which is preferable to a surprise bill in a
  lab but unacceptable in production.
- Key Vault (standard) and LRS storage are cheap at lab scale.
- Delete the lab when you are done (below). Forgotten workspaces keep
  billing for retained data.

## State warning

No backend is configured, so state is **local** (`terraform.tfstate`) and
contains resource IDs/attributes in plain text. Never commit state files,
`.terraform/`, or plan files to source control (check your `.gitignore`).
For anything beyond a throwaway lab, configure a remote backend with
locking and restricted access, supplied outside this repository.

## Teardown

```bash
terraform destroy \
  -var resource_group_name=rg-defenderforge-lab \
  -var name_prefix=dfforge
```

Notes: purge protection means the Key Vault name stays reserved during the
soft-delete window (up to 90 days) even after destroy — pick a new
`name_prefix` if you rebuild immediately. If you created the resource group
only for this lab, removing it afterwards is a separate, deliberate step:

```bash
az group delete --name rg-defenderforge-lab --yes --no-wait
```
