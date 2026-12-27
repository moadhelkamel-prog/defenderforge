// DefenderForge lab - diagnostic settings shipping Key Vault + Storage logs
// to the Log Analytics workspace (feeds detections 06 and storage auditing).
// Cost note: diagnostic log ingestion is billed; enable only needed categories.
@description('Log Analytics workspace resource ID (destination).')
param workspaceId string

@description('Key Vault name (existing resource in this resource group).')
param keyVaultName string

@description('Storage account name (existing resource in this resource group).')
param storageAccountName string

resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: keyVaultName
}

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: storageAccountName
}

resource keyVaultDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  scope: keyVault
  name: 'defenderforge-to-log-analytics'
  properties: {
    workspaceId: workspaceId
    logs: [
      {
        categoryGroup: 'audit'
        enabled: true
      }
    ]
    metrics: [
      {
        category: 'AllMetrics'
        enabled: true
      }
    ]
  }
}

// Blob service is a child resource; its logs are where blob reads/writes land.
resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' existing = {
  parent: storage
  name: 'default'
}

resource storageDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  scope: blobService
  name: 'defenderforge-to-log-analytics'
  properties: {
    workspaceId: workspaceId
    logs: [
      {
        categoryGroup: 'audit'
        enabled: true
      }
    ]
    metrics: [
      {
        category: 'Transaction'
        enabled: true
      }
    ]
  }
}

output keyVaultDiagnosticsId string = keyVaultDiagnostics.id
output storageDiagnosticsId string = storageDiagnostics.id
