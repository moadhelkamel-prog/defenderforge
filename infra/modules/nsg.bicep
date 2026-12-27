// DefenderForge lab - network security group.
// Explicit deny-all inbound at high priority number (evaluated after allows),
// HTTPS (443) allowed, management ports (22/3389) never opened to the internet.
@description('Azure region for the NSG.')
param location string

@description('NSG name.')
param nsgName string

@description('Source prefix allowed to reach 443. Defaults to VirtualNetwork so attaching this NSG never exposes 443 to the internet by accident; set a specific CIDR (or * only for a deliberately public HTTPS service) explicitly.')
param allowedHttpsSourcePrefix string = 'VirtualNetwork'

resource nsg 'Microsoft.Network/networkSecurityGroups@2023-09-01' = {
  name: nsgName
  location: location
  properties: {
    securityRules: [
      {
        name: 'AllowHttpsInbound'
        properties: {
          description: 'Allow inbound HTTPS only, from the configured source prefix (VirtualNetwork by default, not the internet).'
          protocol: 'Tcp'
          sourcePortRange: '*'
          destinationPortRange: '443'
          sourceAddressPrefix: allowedHttpsSourcePrefix
          destinationAddressPrefix: '*'
          access: 'Allow'
          priority: 100
          direction: 'Inbound'
        }
      }
      {
        name: 'DenyAllInbound'
        properties: {
          description: 'Explicit deny for all other inbound traffic (incl. RDP/SSH from the internet).'
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefix: '*'
          destinationAddressPrefix: '*'
          access: 'Deny'
          priority: 4096
          direction: 'Inbound'
        }
      }
    ]
  }
}

output nsgId string = nsg.id
output nsgName string = nsg.name
