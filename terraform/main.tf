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
  daily_quota_gb = 1

  tags = var.tags
}

resource "azurerm_sentinel_log_analytics_workspace_onboarding" "sentinel" {
  workspace_id = azurerm_log_analytics_workspace.sentinel.id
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
  shared_access_key_enabled       = false # force Entra ID / RBAC data-plane auth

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
