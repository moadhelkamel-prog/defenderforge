// DefenderForge lab - main deployment (resource-group scope).
// Deploys: Log Analytics + Microsoft Sentinel, hardened Key Vault, hardened
// Storage, NSG, and diagnostic settings into the workspace.
// This is a lab/toolkit template. It has NOT been deployed by this project to a
// production tenant; validate with `az bicep build` and `--what-if` first.
// COST WARNING: Sentinel/Log Analytics ingestion + retention are billed per GB.
// See infra/README.md before deploying.
targetScope = 'resourceGroup'

@description('Azure region for all resources.')
param location string = resourceGroup().location

@description('Prefix used to build resource names (lowercase, short).')
@minLength(3)
@maxLength(12)
param namePrefix string = 'defenderforge'

@description('Log Analytics retention in days.')
@minValue(30)
@maxValue(730)
param retentionInDays int = 30

@description('Log Analytics pricing tier.')
@allowed([
  'PerGB2018'
  'CapacityReservation'
  'Free'
])
param logAnalyticsSku string = 'PerGB2018'

@description('Daily ingestion cap in GB. Defaults to 1 to bound lab cost (matches terraform/); -1 = no cap, 0 is invalid. A cap drops data once hit, so raise it deliberately, not by default.')
param dailyQuotaGb int = 1

@description('Source prefix allowed to reach 443 through the NSG. VirtualNetwork by default; never widen to * unless the HTTPS service is deliberately public.')
param allowedHttpsSourcePrefix string = 'VirtualNetwork'

// Deterministic suffix keeps globally-unique names (Key Vault / Storage) stable
// across redeployments into the same resource group without hardcoding secrets.
var suffix = take(uniqueString(resourceGroup().id), 6)
var workspaceName = '${namePrefix}-law'
var keyVaultName = take('${namePrefix}-kv-${suffix}', 24)
var storageAccountName = take(replace('${namePrefix}st${suffix}', '-', ''), 24)
var nsgName = '${namePrefix}-nsg'

module logAnalytics 'modules/log-analytics.bicep' = {
  name: 'log-analytics'
  params: {
    location: location
    workspaceName: workspaceName
    sku: logAnalyticsSku
    retentionInDays: retentionInDays
    dailyQuotaGb: dailyQuotaGb
  }
}

module sentinel 'modules/sentinel.bicep' = {
  name: 'sentinel'
  params: {
    workspaceName: logAnalytics.outputs.workspaceName
  }
}

module keyVault 'modules/key-vault.bicep' = {
  name: 'key-vault'
  params: {
    location: location
    keyVaultName: keyVaultName
  }
}

module storage 'modules/storage.bicep' = {
  name: 'storage'
  params: {
    location: location
    storageAccountName: storageAccountName
  }
}

module nsg 'modules/nsg.bicep' = {
  name: 'nsg'
  params: {
    location: location
    nsgName: nsgName
    allowedHttpsSourcePrefix: allowedHttpsSourcePrefix
  }
}

module diagnostics 'modules/diagnostics.bicep' = {
  name: 'diagnostics'
  params: {
    workspaceId: logAnalytics.outputs.workspaceId
    keyVaultName: keyVault.outputs.keyVaultName
    storageAccountName: storage.outputs.storageAccountName
  }
}

output workspaceName string = logAnalytics.outputs.workspaceName
output workspaceId string = logAnalytics.outputs.workspaceId
output keyVaultName string = keyVault.outputs.keyVaultName
output storageAccountName string = storage.outputs.storageAccountName
output nsgName string = nsg.outputs.nsgName
