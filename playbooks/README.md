# Sentinel incident-response playbook (Logic Apps, lab)

`incident-response.json` is an ARM template for a Microsoft Sentinel
**playbook** (Azure Logic Apps, Consumption) that reacts when a Sentinel
incident is created. It is a **lab / portfolio artifact**: it has not been
deployed to a real tenant, contains no real secrets, tenant IDs, or
subscription IDs, and every notification target is a placeholder you must
replace in your own lab.

## Flow

```mermaid
flowchart TD
    A["Microsoft Sentinel incident created<br/>(ApiConnectionWebhook trigger)"] --> B["Compose incident summary<br/>(title, severity, number, URL)"]
    B --> C["Post Teams message<br/>PLACEHOLDER webhook URL parameter"]
    C --> D["Send email<br/>PLACEHOLDER recipient, Office 365 connector"]
    D --> E["Add comment to incident<br/>(Sentinel connector, audit trail)"]
    E --> F{"enableAccountDisable?<br/>default: false"}
    F -- "false (default)" --> G["Stop. Nothing destructive happens."]
    F -- "true (do not set lightly)" --> H["DISABLED placeholder:<br/>PATCH accountEnabled=false via Graph<br/>REPLACE_ME user id - never hardcode"]
```

## ⚠️ WARNINGS — read before deploying anything

- **Test in a lab tenant / lab workspace first.** Never attach an untested
  playbook to a production Sentinel workspace.
- **The account-disable branch is DISABLED and destructive.** It is gated by
  the `enableAccountDisable` parameter, which defaults to `false`, and the
  user ID inside is a `REPLACE_ME` placeholder. Disabling an account locks a
  real person out of everything. If you ever build this for real:
  - add a **human approval step** (e.g. Teams approvals) before the disable,
  - resolve the affected user from the incident entities — never hardcode,
  - exclude break-glass / emergency-access accounts,
  - grant the managed identity the least-privilege Microsoft Graph
    permission and audit every run.
- **Placeholders fail harmlessly on purpose.** The default Teams webhook URL
  and email recipient (`soc-placeholder@contoso.example`) do not reach
  anyone. Replace them only in your lab.
- **No secrets in source control.** `teamsWebhookUrl` is a `securestring`
  parameter supplied at deployment time. Do not commit a real webhook URL.
- Connector action shapes (especially "Add comment to incident") vary by
  connector version — open the deployed workflow in the Logic Apps designer
  and verify/fix each action before enabling an automation rule.

## Parameters

| Parameter | Default | Notes |
|---|---|---|
| `location` | resource group location | Region for Logic App + connections |
| `playbookName` | `defenderforge-incident-response-lab` | Workflow name |
| `workspaceName` | `REPLACE_ME_SENTINEL_WORKSPACE_NAME` | Your lab Sentinel workspace |
| `workspaceResourceGroup` | `REPLACE_ME_WORKSPACE_RESOURCE_GROUP` | Its resource group |
| `teamsWebhookUrl` | *(securestring, required)* | Teams incoming-webhook URL placeholder |
| `notificationEmail` | `soc-placeholder@contoso.example` | Replace with a lab SOC mailbox |
| `enableAccountDisable` | `false` | **Leave false.** Gates the destructive placeholder |

## Deployment steps (lab only)

Prerequisites: an Azure subscription you are allowed to experiment in, a Log
Analytics workspace onboarded to Microsoft Sentinel, and permission to create
Logic Apps + API connections in a resource group.

```bash
# 1. Validate first (no changes made)
az deployment group validate \
  --resource-group <your-lab-resource-group> \
  --template-file incident-response.json \
  --parameters workspaceName=<lab-workspace> \
               workspaceResourceGroup=<lab-workspace-rg> \
               teamsWebhookUrl='<your lab teams webhook url>' \
               notificationEmail='<lab mailbox>'

# 2. Deploy to the lab resource group
az deployment group create \
  --resource-group <your-lab-resource-group> \
  --template-file incident-response.json \
  --parameters workspaceName=<lab-workspace> \
               workspaceResourceGroup=<lab-workspace-rg> \
               teamsWebhookUrl='<your lab teams webhook url>' \
               notificationEmail='<lab mailbox>'
# NOTE: enableAccountDisable is intentionally not passed -> stays false.
```

3. The workflow deploys in **Disabled** state on purpose. In the Azure portal, open each **API connection** the template created
   (`...-azuresentinel`, `...-office365`) and **authorise** it interactively.
   ARM cannot complete OAuth consent for you.
4. Open the Logic App in the designer; verify the Sentinel trigger and the
   "Add comment to incident" action against your connector version.
5. Only after steps 3-4, **enable the workflow** in the portal. Then in Microsoft Sentinel (lab workspace): **Automation → Automation rules →
   Create**, trigger "When incident is created", action "Run playbook",
   select this playbook. Start with a condition that only matches your test
   analytic rule.
6. Create a test incident (e.g. from a scheduled analytic rule over synthetic
   data) and confirm the Teams/email/comment steps fire — and that the
   account-disable branch does **not** run.

## Permissions (least privilege)

| Identity | Needs | Why |
|---|---|---|
| Deployer | Contributor (or Logic App Contributor + connection rights) on the lab resource group | Create workflow + connections |
| Sentinel connection account | Microsoft Sentinel Responder on the lab workspace | Read incident, add comment |
| Office 365 connection account | A mailbox allowed to send | Email placeholder (prefer a shared mailbox) |
| Workflow managed identity | *Nothing by default* | Only the DISABLED branch would need Graph rights — do not grant them unless you deliberately build that step with approval |

Sentinel also needs permission to run playbooks: grant the
**Microsoft Sentinel Automation Contributor** role (or the Sentinel service
principal equivalent) on the playbook's resource group, per Microsoft docs.

## Cost note

Logic Apps Consumption is billed per action execution (plus connector calls);
a lab playbook firing on a handful of test incidents costs cents. The real
cost driver is Microsoft Sentinel / Log Analytics data ingestion and
retention in the workspace — keep lab retention short and delete the lab
resource group when finished:

```bash
az group delete --name <your-lab-resource-group> --yes --no-wait
```
