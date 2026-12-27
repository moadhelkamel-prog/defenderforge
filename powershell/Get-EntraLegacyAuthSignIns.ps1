<#
.SYNOPSIS
    Lists recent Microsoft Entra ID sign-ins over legacy authentication
    protocols (read-only, lab).

.DESCRIPTION
    DefenderForge lab helper. Connects to Microsoft Graph with the
    least-privilege AuditLog.Read.All scope and lists sign-ins from the last
    N days that used a legacy protocol (IMAP, POP3, SMTP AUTH, Exchange
    ActiveSync, MAPI, or other legacy clients). Legacy protocols cannot
    enforce modern MFA, so successful legacy sign-ins mirror the DefenderForge
    detection in detections/04-legacy-authentication.kql and are the accounts
    to migrate or block with Conditional Access.

    This script is READ-ONLY: it never modifies users or policies.
    Sign-in logs require Entra ID P1/P2 for retention beyond 7 days
    (30 days on P1/P2).

.PARAMETER Days
    How many days back to search. Default 7, maximum 30.

.PARAMETER Top
    Maximum number of sign-ins to fetch before client-side filtering.
    Default 999. Increase the lookback carefully on busy tenants.

.PARAMETER OnlySuccessful
    Only return legacy sign-ins that succeeded (status errorCode 0).

.EXAMPLE
    ./Get-EntraLegacyAuthSignIns.ps1 -Days 7 -OnlySuccessful

.EXAMPLE
    ./Get-EntraLegacyAuthSignIns.ps1 | Group-Object ClientAppUsed, UserPrincipalName

.NOTES
    Author: DefenderForge lab. Defensive use only, on tenants you administer.
    Requires the Microsoft.Graph.Authentication and
    Microsoft.Graph.Reports modules (Microsoft Graph PowerShell SDK).
    clientAppUsed values below are the Microsoft Graph enum values; the
    SigninLogs table in Sentinel shows display names instead (for example
    "IMAP4", "Exchange ActiveSync"). Verify against your tenant.
    Syntax was NOT executed in the authoring environment (no pwsh available);
    test in a lab tenant first.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateRange(1, 30)]
    [int]$Days = 7,

    [Parameter()]
    [ValidateRange(1, 999)]
    [int]$Top = 999,

    [Parameter()]
    [switch]$OnlySuccessful
)

$ErrorActionPreference = 'Stop'

# Microsoft Graph clientAppUsed enum values for legacy protocols.
$legacyClientApps = @(
    'exchangeActiveSync',
    'easSupported',
    'imap4',
    'pop3',
    'smtp',
    'mapi',
    'otherClients'
)

try {
    if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Reports)) {
        throw 'Microsoft.Graph.Reports module not found. Install it with: Install-Module Microsoft.Graph -Scope CurrentUser'
    }

    $context = Get-MgContext
    if (-not $context) {
        Write-Verbose 'No Microsoft Graph session found; connecting with AuditLog.Read.All (read-only).'
        Connect-MgGraph -Scopes 'AuditLog.Read.All' -NoWelcome
        $context = Get-MgContext
    }
    elseif ($context.Scopes -notcontains 'AuditLog.Read.All') {
        # Do not silently run under whatever session happens to exist:
        # request the one read-only scope this script needs.
        Write-Verbose 'Existing Microsoft Graph session lacks AuditLog.Read.All; connecting with that read-only scope.'
        Connect-MgGraph -Scopes 'AuditLog.Read.All' -NoWelcome
        $context = Get-MgContext
    }
    # Least-privilege audit: flag (never use) any write scopes on the session.
    $writeScopes = @($context.Scopes | Where-Object { $_ -match 'ReadWrite|\.Write|FullControl' })
    if ($writeScopes.Count -gt 0) {
        Write-Warning "Existing Graph session holds write scope(s) ($($writeScopes -join ', ')). This script is read-only and will not use them; consider Disconnect-MgGraph, then rerun so it reconnects with AuditLog.Read.All only."
    }
    Write-Verbose "Audit: $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')) account=$($context.Account) tenant=$($context.TenantId) scopes=$($context.Scopes -join ',')"

    $since = (Get-Date).ToUniversalTime().AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
    # clientAppUsed is not reliably filterable server-side on signIns,
    # so fetch by date and filter client-side.
    $filter = "createdDateTime ge $since"

    Write-Verbose "Querying sign-ins since $since; legacy client apps: $($legacyClientApps -join ', ')"
    $signIns = @(Get-MgAuditLogSignIn -Filter $filter -Top $Top -Property @(
        'createdDateTime', 'userPrincipalName', 'ipAddress', 'appDisplayName',
        'clientAppUsed', 'conditionalAccessStatus', 'status', 'location'
    ))
    if ($signIns.Count -ge $Top) {
        Write-Warning "Fetched $($signIns.Count) sign-in(s), hitting -Top $Top: results may be truncated. Shorten -Days or use Sentinel/KQL for full coverage."
    }

    $results = foreach ($signIn in $signIns) {
        if ($legacyClientApps -notcontains $signIn.ClientAppUsed) { continue }
        $succeeded = ($signIn.Status.ErrorCode -eq 0)
        if ($OnlySuccessful -and -not $succeeded) { continue }
        [pscustomobject]@{
            CreatedDateTime   = $signIn.CreatedDateTime
            UserPrincipalName = $signIn.UserPrincipalName
            IpAddress         = $signIn.IpAddress
            AppDisplayName    = $signIn.AppDisplayName
            ClientAppUsed     = $signIn.ClientAppUsed
            Succeeded         = $succeeded
            ConditionalAccess = $signIn.ConditionalAccessStatus
            City              = $signIn.Location.City
            CountryOrRegion   = $signIn.Location.CountryOrRegion
        }
    }

    $results | Sort-Object -Property CreatedDateTime -Descending
}
catch {
    Write-Error "Get-EntraLegacyAuthSignIns failed: $($_.Exception.Message)"
    throw
}
