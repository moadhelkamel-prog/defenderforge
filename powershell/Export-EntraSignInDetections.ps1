<#
.SYNOPSIS
    Exports a DefenderForge-style sign-in detection summary to CSV or JSON
    (read-only, lab).

.DESCRIPTION
    DefenderForge lab helper. Pulls recent Microsoft Entra ID sign-ins from
    Microsoft Graph with the least-privilege AuditLog.Read.All scope, then
    classifies them locally into simple detection buckets that mirror the
    DefenderForge KQL/Sigma rules:

      * RiskySignInSuccess  - high-risk sign-in that succeeded (KQL 12)
      * LegacyAuthSuccess   - successful legacy-protocol sign-in (KQL 04)
      * RepeatedFailures    - user with many failures in the window,
                              a brute-force / spray triage hint (KQL 03, 11)
      * MfaFatigueHint      - repeated MFA failure result codes for one user
                              (KQL 02; result codes 50074, 50076, 500121)

    This is a lightweight triage export, not a SIEM: thresholds are simple,
    there is no baselining, and busy tenants will hit the -Top fetch limit.
    The script is READ-ONLY against the tenant; the only write is the local
    output file you ask for.

.PARAMETER Days
    How many days back to search. Default 7, maximum 30.

.PARAMETER Top
    Maximum number of sign-ins to fetch. Default 999.

.PARAMETER OutputPath
    Local file to write, for example ./detections.csv or ./detections.json.

.PARAMETER Format
    Csv or Json. Default Csv.

.PARAMETER Force
    Overwrite OutputPath if it already exists. Without -Force the script
    refuses, so a previous sensitive export is never silently replaced.

.PARAMETER FailureThreshold
    Failures per user in the window before a RepeatedFailures row is emitted.
    Default 10.

.EXAMPLE
    ./Export-EntraSignInDetections.ps1 -Days 3 -OutputPath ./detections.csv

.EXAMPLE
    ./Export-EntraSignInDetections.ps1 -Days 7 -Format Json -OutputPath ./detections.json -Verbose

.NOTES
    Author: DefenderForge lab. Defensive use only, on tenants you administer.
    Requires the Microsoft.Graph.Authentication and
    Microsoft.Graph.Reports modules (Microsoft Graph PowerShell SDK).
    Exported files contain sign-in metadata (UPNs, IPs): handle them as
    sensitive security data and do not commit them to source control.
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

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath,

    [Parameter()]
    [ValidateSet('Csv', 'Json')]
    [string]$Format = 'Csv',

    [Parameter()]
    [ValidateRange(2, 1000)]
    [int]$FailureThreshold = 10,

    [Parameter()]
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

$legacyClientApps = @(
    'exchangeActiveSync', 'easSupported', 'imap4', 'pop3', 'smtp', 'mapi',
    'otherClients'
)
$mfaFailureCodes = @(50074, 50076, 500121)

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
    $filter = "createdDateTime ge $since"

    Write-Verbose "Querying sign-ins since $since (top $Top)."
    $signIns = @(Get-MgAuditLogSignIn -Filter $filter -Top $Top -Property @(
        'createdDateTime', 'userPrincipalName', 'ipAddress', 'appDisplayName',
        'clientAppUsed', 'riskLevelAggregated', 'riskState',
        'conditionalAccessStatus', 'status'
    ))
    Write-Verbose "Fetched $($signIns.Count) sign-in(s); classifying locally."
    if ($signIns.Count -ge $Top) {
        Write-Warning "Fetched $($signIns.Count) sign-in(s), hitting -Top $Top: detections may be incomplete. Shorten -Days or use Sentinel/KQL for full coverage."
    }

    $detections = [System.Collections.Generic.List[object]]::new()

    foreach ($signIn in $signIns) {
        $succeeded = ($signIn.Status.ErrorCode -eq 0)

        if ($succeeded -and ($signIn.RiskLevelAggregated -eq 'high' -or $signIn.RiskState -eq 'atRisk')) {
            $detections.Add([pscustomobject]@{
                Detection         = 'RiskySignInSuccess'
                Severity          = 'High'
                CreatedDateTime   = $signIn.CreatedDateTime
                UserPrincipalName = $signIn.UserPrincipalName
                IpAddress         = $signIn.IpAddress
                Detail            = "risk=$($signIn.RiskLevelAggregated) state=$($signIn.RiskState) app=$($signIn.AppDisplayName)"
            })
        }

        if ($succeeded -and ($legacyClientApps -contains $signIn.ClientAppUsed)) {
            $detections.Add([pscustomobject]@{
                Detection         = 'LegacyAuthSuccess'
                Severity          = 'Medium'
                CreatedDateTime   = $signIn.CreatedDateTime
                UserPrincipalName = $signIn.UserPrincipalName
                IpAddress         = $signIn.IpAddress
                Detail            = "clientAppUsed=$($signIn.ClientAppUsed) app=$($signIn.AppDisplayName)"
            })
        }
    }

    # Aggregate hints: repeated failures and MFA-fatigue result codes per user.
    $failuresByUser = $signIns |
        Where-Object { $_.Status.ErrorCode -ne 0 } |
        Group-Object -Property UserPrincipalName

    foreach ($group in $failuresByUser) {
        if ($group.Count -ge $FailureThreshold) {
            $detections.Add([pscustomobject]@{
                Detection         = 'RepeatedFailures'
                Severity          = 'High'
                CreatedDateTime   = ($group.Group | Sort-Object CreatedDateTime -Descending | Select-Object -First 1).CreatedDateTime
                UserPrincipalName = $group.Name
                IpAddress         = (($group.Group.IpAddress | Sort-Object -Unique) -join ';')
                Detail            = "$($group.Count) failures in $Days day(s); check for a later success"
            })
        }

        $mfaFailures = @($group.Group | Where-Object { $mfaFailureCodes -contains $_.Status.ErrorCode })
        if ($mfaFailures.Count -ge 5) {
            $detections.Add([pscustomobject]@{
                Detection         = 'MfaFatigueHint'
                Severity          = 'High'
                CreatedDateTime   = ($mfaFailures | Sort-Object CreatedDateTime -Descending | Select-Object -First 1).CreatedDateTime
                UserPrincipalName = $group.Name
                IpAddress         = (($mfaFailures.IpAddress | Sort-Object -Unique) -join ';')
                Detail            = "$($mfaFailures.Count) MFA failure/denial result codes in $Days day(s)"
            })
        }
    }

    if ((Test-Path -LiteralPath $OutputPath) -and -not $Force) {
        throw "OutputPath '$OutputPath' already exists; pass -Force to overwrite it."
    }

    $sorted = @($detections | Sort-Object -Property CreatedDateTime -Descending)
    Write-Verbose "Classified $($sorted.Count) detection row(s)."

    if ($Format -eq 'Json') {
        if ($sorted.Count -eq 0) {
            '[]' | Out-File -FilePath $OutputPath -Encoding utf8
        }
        else {
            $sorted | ConvertTo-Json -Depth 4 | Out-File -FilePath $OutputPath -Encoding utf8
        }
    }
    elseif ($sorted.Count -eq 0) {
        # Export-Csv writes nothing for an empty set; emit the header instead.
        'Detection,Severity,CreatedDateTime,UserPrincipalName,IpAddress,Detail' |
            Out-File -FilePath $OutputPath -Encoding utf8
    }
    else {
        $sorted | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding utf8
    }

    Write-Host "Wrote $($sorted.Count) detection row(s) to $OutputPath"
    $sorted
}
catch {
    Write-Error "Export-EntraSignInDetections failed: $($_.Exception.Message)"
    throw
}
