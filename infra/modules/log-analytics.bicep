// DefenderForge lab - Log Analytics workspace (Sentinel data store)
// Cost note: ingestion + retention are billed per GB. Keep retention short in a lab.
@description('Azure region for the workspace.')
param location string

@description('Workspace name.')
param workspaceName string

@description('Pricing tier. PerGB2018 is pay-as-you-go; commitment tiers exist for scale.')
@allowed([
  'PerGB2018'
  'CapacityReservation'
  'Free'
])
param sku string = 'PerGB2018'

@description('Data retention in days (30-730 for paid tiers).')
@minValue(30)
@maxValue(730)
param retentionInDays int = 30

@description('Daily ingestion cap in GB. Defaults to 1 to bound lab cost; -1 means no cap (0 is invalid). A cap protects a lab budget but drops data once hit.')
param dailyQuotaGb int = 1

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: workspaceName
  location: location
  properties: {
    sku: {
      name: sku
    }
    retentionInDays: retentionInDays
    workspaceCapping: {
      dailyQuotaGb: dailyQuotaGb
    }
    features: {
      enableLogAccessUsingOnlyResourcePermissions: true
    }
    publicNetworkAccessForIngestion: 'Enabled'
    publicNetworkAccessForQuery: 'Enabled'
  }
}

output workspaceId string = workspace.id
output workspaceName string = workspace.name
output customerId string = workspace.properties.customerId
