// DefenderForge lab - hardened Key Vault.
// RBAC authorization (no access policies), purge protection + soft delete,
// public network access disabled, network ACLs deny by default. Reach it via
// private endpoint, or add a deliberate temporary exception and revert it.
@description('Azure region for the vault.')
param location string

@description('Key Vault name (3-24 chars, globally unique).')
param keyVaultName string

@description('Entra ID tenant ID. Defaults to the deployment tenant; never hardcode a real tenant ID in source.')
param tenantId string = tenant().tenantId

@description('Soft-delete retention in days (7-90).')
@minValue(7)
@maxValue(90)
param softDeleteRetentionInDays int = 90

resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: keyVaultName
  location: location
  properties: {
    sku: {
      family: 'A'
      name: 'standard'
    }
    tenantId: tenantId
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: softDeleteRetentionInDays
    enablePurgeProtection: true
    enabledForDeployment: false
    enabledForDiskEncryption: false
    enabledForTemplateDeployment: false
    publicNetworkAccess: 'Disabled'
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'AzureServices'
      ipRules: []
      virtualNetworkRules: []
    }
  }
}

output keyVaultId string = keyVault.id
output keyVaultName string = keyVault.name
output keyVaultUri string = keyVault.properties.vaultUri
