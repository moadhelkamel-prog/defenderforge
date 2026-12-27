output "resource_group_name" {
  description = "Existing resource group the lab resources were placed in."
  value       = data.azurerm_resource_group.lab.name
}

output "location" {
  description = "Azure region inherited from the resource group."
  value       = local.location
}

output "log_analytics_workspace_id" {
  description = "Resource ID of the Sentinel Log Analytics workspace (use it when wiring data connectors / analytic rules)."
  value       = azurerm_log_analytics_workspace.sentinel.id
}

output "log_analytics_workspace_name" {
  description = "Name of the Sentinel Log Analytics workspace."
  value       = azurerm_log_analytics_workspace.sentinel.name
}

output "key_vault_name" {
  description = "Name of the hardened lab Key Vault. No secrets are created by this template."
  value       = azurerm_key_vault.lab.name
}

output "key_vault_uri" {
  description = "Vault URI of the lab Key Vault."
  value       = azurerm_key_vault.lab.vault_uri
}

output "storage_account_name" {
  description = "Name of the hardened lab storage account."
  value       = azurerm_storage_account.lab.name
}

output "nsg_name" {
  description = "Name of the lab NSG (standalone; attach to a subnet/NIC deliberately). 443 is allowed from VirtualNetwork only by default."
  value       = azurerm_network_security_group.lab.name
}

output "next_steps" {
  description = "What to do after a lab apply."
  value       = "Enable Entra ID sign-in/audit log connectors into the workspace, import detections from ../detections, then destroy the lab when finished. See terraform/README.md cost and teardown notes."
}
