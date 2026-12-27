# DefenderForge architecture

DefenderForge mirrors how a Microsoft security team actually works, at lab
scale. Each layer is a separate artifact type a SOC / detection engineer /
cloud security engineer touches in production.

## Layers

1. **Identity telemetry** — Entra ID sign-in and audit logs are the highest
   value signal for identity attacks. The Python engine consumes the same
   JSON shape Microsoft Graph returns (`/auditLogs/signIns`), so the lab
   transfers directly to real exports.
2. **Detection, three ways** — the same logic expressed as Python rules
   (local, testable), Sentinel KQL (production SIEM), and Sigma (portable).
   Writing a detection in all three is deliberate: it proves the logic is
   understood, not copied from a query gallery.
3. **Platform as code** — Bicep (primary, Microsoft-native) and Terraform
   (alternative) provision Log Analytics, Sentinel, Key Vault, Storage and
   NSG with secure defaults: RBAC, purge protection, no public blob access,
   TLS 1.2, deny-by-default network rules, diagnostic settings everywhere.
4. **Guardrails** — Azure Policy definitions prevent the misconfigurations
   the detections would otherwise have to catch (public storage, RDP from
   internet, missing diagnostics). Prevention beats detection.
5. **Response** — a Logic Apps SOAR playbook reacts to Sentinel incidents
   (notify, comment, optional disabled account-disable step with warnings).
6. **Hunting & training** — read-only PowerShell Graph scripts for ad-hoc
   investigation, and defensive scenarios that walk an analyst through
   MFA fatigue, password spray and token theft using synthetic data.

## Data flow (Python engine)

```text
signins.json ──► parser ──► SignInEvent[] ──► detections (8 rules)
                                │                     │
                                ▼                     ▼
                            SQLite events        SQLite detections
                                                      │
                                          dashboard / API / JSON / CSV
```

Design choices: standard library only (runs anywhere, no supply-chain risk),
SQLite (one file, zero administration at lab scale), server-rendered
dashboard with inline SVG (no CDN, works offline), configurable thresholds
with anti-spam window handling in the spray/brute-force rules.

## Trust boundaries & safety

- Demo data is synthetic and labelled everywhere it appears.
- PowerShell scripts are read-only (`AuditLog.Read.All` style scopes).
- The SOAR account-disable action ships disabled with warnings.
- Dashboard has no auth in v1: localhost / trusted network only.
- Nothing in this repo contains real tenant, subscription or user data.
