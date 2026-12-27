<#
.SYNOPSIS
    Lists recent high-risk Microsoft Entra ID sign-ins (read-only, lab).

.DESCRIPTION
    DefenderForge lab helper. Connects to Microsoft Graph with the
    least-privilege AuditLog.Read.All scope and lists sign-ins from the last
    N days that Entra ID Protection rated high risk or marked atRisk.
    Successful high-risk sign-ins are flagged first because they mirror the
    DefenderForge detection "High-Risk Sign-in That Succeeded"
    (detections/12-risky-signin-success.kql).

    This script is READ-ONLY: it never modifies users, policies, or risk
    state. Risk fields require Entra ID P1/P2 licensing (P2 for full ID
    Protection risk); without it the fields may be empty and nothing returns.
    Sign-in logs are retained for a limited window (30 days on P1/P2).

.PARAMETER Days
    How many days back to search. Default 7, maximum 30.

.PARAMETER Top
    Maximum number of sign-ins to return. Default 100.

.PARAMETER OnlySuccessful
    Only return sign-ins that succeeded (status errorCode 0).

.EXAMPLE
    ./Get-EntraRiskySignIns.ps1 -Days 3 -OnlySuccessful

.EXAMPLE
    ./Get-EntraRiskySignIns.ps1 -Days 7 | Format-Table CreatedDateTime, UserPrincipalName, IpAddress, RiskLevelAggregated

.NOTES
    Author: DefenderForge lab. Defensive use only, on tenants you administer.
    Requires the Microsoft.Graph.Authentication and
    Microsoft.Graph.Reports modules (Microsoft Graph PowerShell SDK).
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
    [int]$Top = 100,

    [Parameter()]
    [switch]$OnlySuccessful
)

$ErrorActionPreference = 'Stop'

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
    # Graph filter support on signIns is limited; filter by date + risk level
    # server-side, then refine client-side.
    $filter = "createdDateTime ge $since and (riskLevelAggregated eq 'high' or riskState eq 'atRisk')"

    Write-Verbose "Querying sign-ins since $since with filter: $filter"
    $signIns = @(Get-MgAuditLogSignIn -Filter $filter -Top $Top -Property @(
        'createdDateTime', 'userPrincipalName', 'userDisplayName', 'ipAddress',
        'appDisplayName', 'clientAppUsed', 'riskLevelAggregated',
        'riskLevelDuringSignIn', 'riskState', 'riskDetail',
        'conditionalAccessStatus', 'status', 'location'
    ))
    if ($signIns.Count -ge $Top) {
        Write-Warning "Fetched $($signIns.Count) sign-in(s), hitting -Top $Top: results may be truncated. Shorten -Days or use Sentinel/KQL for full coverage."
    }

    $results = foreach ($signIn in $signIns) {
        $succeeded = ($signIn.Status.ErrorCode -eq 0)
        if ($OnlySuccessful -and -not $succeeded) { continue }
        [pscustomobject]@{
            CreatedDateTime       = $signIn.CreatedDateTime
            UserPrincipalName     = $signIn.UserPrincipalName
            IpAddress             = $signIn.IpAddress
            AppDisplayName        = $signIn.AppDisplayName
            ClientAppUsed         = $signIn.ClientAppUsed
            Succeeded             = $succeeded
            RiskLevelAggregated   = $signIn.RiskLevelAggregated
            RiskLevelDuringSignIn = $signIn.RiskLevelDuringSignIn
            RiskState             = $signIn.RiskState
            RiskDetail            = $signIn.RiskDetail
            ConditionalAccess     = $signIn.ConditionalAccessStatus
            City                  = $signIn.Location.City
            CountryOrRegion       = $signIn.Location.CountryOrRegion
        }
    }

    # Successful high-risk sign-ins first: they are the priority triage case.
    $results | Sort-Object -Property @{ Expression = 'Succeeded'; Descending = $true }, CreatedDateTime -Descending
}
catch {
    Write-Error "Get-EntraRiskySignIns failed: $($_.Exception.Message)"
    throw
}
