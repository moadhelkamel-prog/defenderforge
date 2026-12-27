# DefenderForge lab infrastructure (Terraform alternative to ../infra Bicep).
#
# LAB / PORTFOLIO TEMPLATE ONLY. This has not been applied to any real
# subscription. It creates the minimum hardened landing zone for the
# DefenderForge detections: a Log Analytics workspace onboarded to Microsoft
# Sentinel, a hardened Key Vault, and a private-by-default storage account.
# No subscription IDs, tenant IDs, or secrets are hardcoded; the tenant ID
# is read from the authenticated Azure CLI / provider context.

data "azurerm_resource_group" "lab" {
  name = var.resource_group_name
}

data "azurerm_client_config" "current" {}

locals {
  location = data.azurerm_resource_group.lab.location
}

# ---------------------------------------------------------------------------
# Log Analytics + Microsoft Sentinel
# ---------------------------------------------------------------------------
resource "azurerm_log_analytics_workspace" "sentinel" {
  name                = "${var.name_prefix}-law-sentinel-lab"
  location            = local.location
  resource_group_name = data.azurerm_resource_group.lab.name
  sku                 = "PerGB2018"
  retention_in_days   = var.log_analytics_retention_days

  # Lab guardrail: cap daily ingestion so a noisy connector cannot produce a
  # surprise bill. -1 would mean unlimited; do not use that in a lab.
  daily_quota_gb = var.daily_quota_gb

  # Explicit, matching infra/modules/log-analytics.bicep: public ingestion /
  # query stay enabled because Sentinel data connectors need them without an
  # Azure Monitor Private Link Scope. Disable both only behind AMPLS/private
  # endpoints, in Bicep and Terraform together.
  internet_ingestion_enabled = true
  internet_query_enabled     = true

  tags = var.tags
}

resource "azurerm_sentinel_log_analytics_workspace_onboarding" "sentinel" {
  workspace_id                 = azurerm_log_analytics_workspace.sentinel.id
  customer_managed_key_enabled = false # explicit, matches infra/modules/sentinel.bicep
}

# ---------------------------------------------------------------------------
# Key Vault (hardened: RBAC, purge protection, no public network access)
# ---------------------------------------------------------------------------
resource "azurerm_key_vault" "lab" {
  name                = "${var.name_prefix}-kv-lab"
  location            = local.location
  resource_group_name = data.azurerm_resource_group.lab.name
  tenant_id           = data.azurerm_client_config.current.tenant_id
  sku_name            = "standard"

  # Azure RBAC for data-plane authorisation instead of legacy access policies.
  enable_rbac_authorization = true

  # Recoverability / anti-ransomware posture.
  purge_protection_enabled   = true
  soft_delete_retention_days = 90

  # No public network access; reach it via private endpoint / trusted
  # networks in a real deployment. In a throwaway lab you may need to relax
  # this temporarily from your own IP - do so consciously, then revert.
  public_network_access_enabled = false

  # Explicitly off (matches infra/modules/key-vault.bicep): nothing may pull
  # secrets during VM deployment, disk encryption, or template deployment.
  enabled_for_deployment          = false
  enabled_for_disk_encryption     = false
  enabled_for_template_deployment = false

  network_acls {
    default_action = "Deny"
    bypass         = "AzureServices"
  }

  tags = var.tags
}

# ---------------------------------------------------------------------------
# Storage account (hardened: no public blobs, TLS 1.2+, no shared keys)
# ---------------------------------------------------------------------------
resource "azurerm_storage_account" "lab" {
  # Storage names: 3-24 chars, lowercase letters/digits only, globally unique.
  # If this name is taken, change var.name_prefix - do not add random suffixes
  # by hand without updating the outputs you rely on.
  name                = "${var.name_prefix}stlab"
  location            = local.location
  resource_group_name = data.azurerm_resource_group.lab.name

  account_tier             = "Standard"
  account_replication_type = "LRS" # cheapest; lab only, not a durability choice
  account_kind             = "StorageV2"

  min_tls_version                 = "TLS1_2"
  https_traffic_only_enabled      = true
  allow_nested_items_to_be_public = false
  public_network_access_enabled   = false
  shared_access_key_enabled        = false # force Entra ID / RBAC data-plane auth
  cross_tenant_replication_enabled = false
  default_to_oauth_authentication = true

  blob_properties {
    delete_retention_policy {
      days = 7
    }
    container_delete_retention_policy {
      days = 7
    }
  }

  network_rules {
    default_action = "Deny"
    bypass         = ["AzureServices"]
  }

  tags = var.tags
}

# ---------------------------------------------------------------------------
# NSG (parity with infra/modules/nsg.bicep; standalone, attach deliberately)
# ---------------------------------------------------------------------------
resource "azurerm_network_security_group" "lab" {
  name                = "${var.name_prefix}-nsg-lab"
  location            = local.location
  resource_group_name = data.azurerm_resource_group.lab.name

  security_rule {
    name                       = "AllowHttpsInbound"
    description                = "Allow inbound HTTPS only, from the configured source prefix (VirtualNetwork by default, not the internet)."
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = var.allowed_https_source_prefix
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "DenyAllInbound"
    description                = "Explicit deny for all other inbound traffic (incl. RDP/SSH from the internet)."
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  tags = var.tags
}

# ---------------------------------------------------------------------------
# Diagnostic settings (parity with infra/modules/diagnostics.bicep)
# Audit categories only, to limit ingestion cost.
# ---------------------------------------------------------------------------
resource "azurerm_monitor_diagnostic_setting" "key_vault" {
  name                       = "defenderforge-to-log-analytics"
  target_resource_id         = azurerm_key_vault.lab.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.sentinel.id

  enabled_log {
    category_group = "audit"
  }

  metric {
    category = "AllMetrics"
    enabled  = true
  }
}

resource "azurerm_monitor_diagnostic_setting" "storage_blob" {
  name                       = "defenderforge-to-log-analytics"
  target_resource_id         = "${azurerm_storage_account.lab.id}/blobServices/default"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.sentinel.id

  enabled_log {
    category_group = "audit"
  }

  metric {
    category = "Transaction"
    enabled  = true
  }
}
