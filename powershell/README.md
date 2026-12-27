# PowerShell helpers — Entra ID sign-in triage (read-only, lab)

Three **read-only** Microsoft Graph PowerShell scripts that mirror
DefenderForge detections for quick triage in a tenant you administer.
They never modify users, policies, or risk state.

| Script | Mirrors | What it lists |
|---|---|---|
| `Get-EntraRiskySignIns.ps1` | KQL 12 / Sigma risky sign-in | High-risk / at-risk sign-ins, successes first |
| `Get-EntraLegacyAuthSignIns.ps1` | KQL 04 / Sigma legacy auth | IMAP/POP3/SMTP AUTH/ActiveSync/etc. sign-ins |
| `Export-EntraSignInDetections.ps1` | KQL 02, 03, 04, 11, 12 | Classified detection rows exported to CSV/JSON |

> **Honest status:** these scripts were authored in a Linux VM **without
> PowerShell (`pwsh`) installed**, so their syntax was **not executed or
> parse-checked** there. They follow documented Microsoft Graph PowerShell
> SDK patterns (`Connect-MgGraph`, `Get-MgAuditLogSignIn`), but you should
> run them first in a lab tenant, with `-Verbose`, before trusting output.
> If a property or filter errors in your tenant, check the current
> `Get-MgAuditLogSignIn` documentation — Graph sign-in filter support is
> limited and evolves.

## Prerequisites

- PowerShell 7+ (Windows PowerShell 5.1 also works with the Graph SDK).
- Microsoft Graph PowerShell SDK:

  ```powershell
  Install-Module Microsoft.Graph -Scope CurrentUser
  # or just the pieces used here:
  Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Reports -Scope CurrentUser
  ```

- An account in the target tenant that can consent to / be granted the scope
  below. Sign-in log access also depends on licensing: retention is 7 days
  (free) or 30 days (Entra ID P1/P2), and ID Protection risk fields need P2
  for full fidelity.

## Permissions (least privilege)

| Scope | Type | Why | Write access? |
|---|---|---|---|
| `AuditLog.Read.All` | Delegated | Read sign-in logs via `Get-MgAuditLogSignIn` | **No — read-only** |

That is the only scope requested. The scripts deliberately do **not** ask for
`Directory.ReadWrite.All`, `User.ReadWrite.All`, or risk-dismissal scopes:
triage first, remediate through your normal admin process. If your tenant
requires admin consent for `AuditLog.Read.All`, a Global Administrator /
Privileged Role Administrator must grant it — do not work around that.

## Usage

```powershell
# High-risk sign-ins that succeeded, last 3 days
./Get-EntraRiskySignIns.ps1 -Days 3 -OnlySuccessful

# Who is still using legacy protocols?
./Get-EntraLegacyAuthSignIns.ps1 -Days 7 -OnlySuccessful |
    Group-Object UserPrincipalName, ClientAppUsed

# Export a triage summary (handle the file as sensitive security data)
./Export-EntraSignInDetections.ps1 -Days 7 -OutputPath ./detections.csv
./Export-EntraSignInDetections.ps1 -Days 3 -Format Json -OutputPath ./detections.json -Verbose

# Built-in help for any script
Get-Help ./Get-EntraRiskySignIns.ps1 -Full
```

Each script reuses an existing `Connect-MgGraph` session **only if it already
holds `AuditLog.Read.All`**; otherwise it connects interactively with that
read-only scope. If the existing session also holds write scopes, the script
warns and does not use them — disconnect and rerun for a clean least-privilege
session. Run with `-Verbose` for an audit line (time, account, tenant, scopes)
and a warning if the `-Top` fetch limit may have truncated results. The export
script refuses to overwrite an existing output file unless `-Force` is passed.

## Caveats

- **Fetch limits:** `-Top` caps how many sign-ins are fetched (Graph paging
  is not exhausted). On a busy tenant, shorten `-Days` or use Sentinel/KQL
  (`../detections/`) instead — these scripts are a triage shortcut, not a SIEM.
- **Field-name differences:** Graph `clientAppUsed` uses enum values
  (`imap4`, `exchangeActiveSync`, ...); Sentinel `SigninLogs.ClientAppUsed`
  uses display names (`IMAP4`, `Exchange ActiveSync`). The Sigma/KQL rules
  use the Sentinel shape; these scripts use the Graph shape.
- **Sensitive output:** exports contain UPNs and IP addresses. Store them
  securely, never commit them to source control.
- **Defensive use only**, on tenants you own or are authorised to administer.
