terraform {
  required_version = ">= 1.5.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.110"
    }
  }

  # Backend intentionally NOT configured in this lab template.
  # Default local state contains resource IDs and attributes in plain text:
  # never commit terraform.tfstate to source control. For anything beyond a
  # throwaway lab, configure a remote backend with locking and access
  # control (for example an Azure Storage backend in a separate, restricted
  # resource group) and supply its values outside this repository.
  # backend "azurerm" {}
}

provider "azurerm" {
  features {
    key_vault {
      # Lab convenience vs safety: with purge protection on, soft-deleted
      # vaults cannot be purged early. Keep recovery behaviour explicit.
      purge_soft_delete_on_destroy    = false
      recover_soft_deleted_key_vaults = true
    }
    resource_group {
      prevent_deletion_if_contains_resources = true
    }
  }

  # No subscription_id / tenant_id is hardcoded here. Authenticate with the
  # Azure CLI (az login) or environment variables (ARM_SUBSCRIPTION_ID etc.)
  # in your own lab subscription.
}
