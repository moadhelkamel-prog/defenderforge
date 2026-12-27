// DefenderForge lab - hardened storage account.
// No public blob access, TLS 1.2 minimum, HTTPS only, encryption at rest,
// network ACLs deny by default with trusted Azure services bypass.
@description('Azure region for the storage account.')
param location string

@description('Storage account name (3-24 chars, lowercase alphanumeric, globally unique).')
param storageAccountName string

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageAccountName
  location: location
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    accessTier: 'Hot'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    isHnsEnabled: false
    encryption: {
      keySource: 'Microsoft.Storage'
      services: {
        blob: {
          enabled: true
          keyType: 'Account'
        }
        file: {
          enabled: true
          keyType: 'Account'
        }
      }
    }
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'AzureServices'
      ipRules: []
      virtualNetworkRules: []
    }
  }
}

output storageAccountId string = storage.id
output storageAccountName string = storage.name
