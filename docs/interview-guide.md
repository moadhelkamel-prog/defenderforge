# Interview guide — explaining DefenderForge

## 30-second pitch (EN)

"DefenderForge is a Microsoft detection-engineering lab I built end to end.
It analyses Entra ID sign-in logs with eight MITRE-mapped detections —
impossible travel, MFA fatigue, password spray, token replay — and expresses
the same logic as twelve Sentinel KQL analytics rules and Sigma rules. Around
that I built the platform: Bicep and Terraform for Log Analytics, Sentinel,
Key Vault and Storage with secure defaults, Azure Policy guardrails, a Logic
Apps SOAR playbook, and read-only PowerShell Graph hunting scripts. It's a lab
with synthetic data, over a hundred automated tests, and honest limitations
documented — built to understand how Microsoft's security stack fits together,
not just to use one console."

## Pitch (FR)

« DefenderForge est un laboratoire de détection Microsoft construit de bout en
bout : analyse des journaux Entra ID avec huit détections mappées MITRE,
douze requêtes KQL pour Sentinel, règles Sigma, infrastructure Bicep et
Terraform durcie, Azure Policy, playbook SOAR Logic Apps et scripts
PowerShell Graph en lecture seule. Données synthétiques, plus de cent tests,
limites assumées et documentées. »

## Likely questions

**Why Python *and* KQL *and* Sigma for the same detections?**
Python makes the logic testable locally with unit tests; KQL is where it runs
in production Sentinel; Sigma makes it portable. Writing all three proves I
understand the detection, not just one query language.

**How do you handle false positives?**
Configurable thresholds and windows, severity graduation, entity allowlists
in the KQL headers, and tuning notes per rule (VPN egress for impossible
travel, shared NAT for spray). In production I'd baseline per tenant before
enabling incident creation.

**What does Sentinel cost and how do you control it?**
Ingestion per GB plus retention. Controls: daily cap, short retention,
filtering noisy tables at ingestion (DCR transformations), commitment tiers
at scale, budget alerts. My deploy guide warns about this before any command.

**Where does Zero Trust show up?**
Verify explicitly (risk-based detections, MFA fatigue), least privilege
(RBAC Key Vault, read-only Graph scopes, policy guardrails), assume breach
(token replay detection, SOAR response, diagnostics everywhere).

**Bicep or Terraform?**
Bicep is Microsoft-native with day-one resource support; Terraform is
multi-cloud and stateful. I built both for the same platform to compare —
and I know state management is Terraform's operational cost.

**What are the limitations?**
Lab scale, synthetic data, batch ingestion, dashboard without auth, artifacts
not deployed to a production tenant. Each has a roadmap item. I'd rather
state limits clearly than oversell — that's how I'd work in a SOC too.

**How would you productionise it?**
Deploy analytics rules via ARM/Bicep from the KQL pack, stream sign-ins via
Event Hub, add Defender XDR hunting queries, Conditional Access report-only
policies, and measure detection quality with purple-team scenarios.
