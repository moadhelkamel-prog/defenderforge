# Deploying DefenderForge artifacts to Azure

> ⚠️ **Cost warning first.** Log Analytics + Microsoft Sentinel charge for
> data ingestion (per GB) and retention beyond the included period. A lab
> with sign-in/audit logs can still generate a real bill. Set a budget alert,
> use the daily cap parameter, keep retention short, and delete the resource
> group when done. Nothing here has been deployed by the author to a
> production tenant — validate everything in a lab subscription first.

## 1. Infrastructure (Bicep)

```bash
az login
az group create --name rg-defenderforge-lab --location westeurope
az deployment group what-if \
  --resource-group rg-defenderforge-lab \
  --template-file infra/main.bicep \
  --parameters infra/main.parameters.json
az deployment group create \
  --resource-group rg-defenderforge-lab \
  --template-file infra/main.bicep \
  --parameters infra/main.parameters.json
```

Validate syntax first with `az bicep build --file infra/main.bicep`
(Bicep CLI was not available in the authoring environment; the templates are
structure-tested, not compiled in CI.)

Terraform alternative: see [`terraform/README.md`](../terraform/README.md).

## 2. Connect data to Sentinel

Enable connectors for Microsoft Entra ID (sign-in + audit logs) and Azure
Activity in the Sentinel workspace. Note licensing: some Entra ID protection
signals (risk) require Entra ID P2.

## 3. Analytics rules from the KQL pack

Create scheduled analytics rules from `detections/*.kql` (portal:
Sentinel → Analytics → Create → Scheduled query rule), mapping entities
(Account, IP) and setting severity from each file header. Start with a
7-day lookback in audit/tuning mode before enabling incident creation.

## 4. Azure Policy guardrails

Assign definitions from `policies/` in **audit** mode first, review
compliance, then switch to deny. See [`policies/README.md`](../policies/README.md).

## 5. SOAR playbook

Deploy `playbooks/incident-response.json` (Logic Apps) and attach it to
Sentinel automation rules. Keep the account-disable step disabled until you
have an approval process. See [`playbooks/README.md`](../playbooks/README.md).

## 6. Teardown

```bash
az group delete --name rg-defenderforge-lab --yes --no-wait
```

Also remove policy assignments and check for orphaned diagnostic settings.
