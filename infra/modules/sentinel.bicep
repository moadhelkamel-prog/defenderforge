// DefenderForge lab - enable Microsoft Sentinel on a Log Analytics workspace.
// Sentinel billing is driven by data ingested into the workspace; see infra/README.md.
@description('Name of the existing Log Analytics workspace to onboard to Sentinel.')
param workspaceName string

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

// Onboarding state resource: creating this enables Sentinel on the workspace.
resource sentinel 'Microsoft.SecurityInsights/onboardingStates@2024-03-01' = {
  scope: workspace
  name: 'default'
  properties: {
    customerManagedKey: false
  }
}

output sentinelId string = sentinel.id
