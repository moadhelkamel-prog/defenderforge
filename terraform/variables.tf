variable "resource_group_name" {
  description = "Name of an EXISTING resource group for the lab resources. This template deliberately looks the group up instead of creating one, so a stray apply cannot silently create infrastructure in an unexpected place."
  type        = string
  default     = "rg-defenderforge-lab"

  validation {
    condition     = can(regex("^[A-Za-z0-9._()-]{1,90}$", var.resource_group_name))
    error_message = "resource_group_name must be a valid Azure resource group name."
  }
}

variable "name_prefix" {
  description = "Short lowercase prefix used to build resource names, for example 'dfforge'. Keep it short: storage account and key vault names have strict length limits."
  type        = string
  default     = "dfforge"

  validation {
    condition     = can(regex("^[a-z0-9]{3,10}$", var.name_prefix))
    error_message = "name_prefix must be 3-10 lowercase letters or digits."
  }
}

variable "log_analytics_retention_days" {
  description = "Log Analytics data retention in days. Short by default to control lab cost; Sentinel pricing is driven mainly by ingestion and retention."
  type        = number
  default     = 30

  validation {
    condition     = var.log_analytics_retention_days >= 30 && var.log_analytics_retention_days <= 730
    error_message = "log_analytics_retention_days must be between 30 and 730."
  }
}

variable "tags" {
  description = "Tags applied to every resource. The defaults label this as a lab so cost and ownership are obvious in the portal."
  type        = map(string)
  default = {
    project     = "DefenderForge"
    environment = "lab"
    managed_by  = "terraform"
    data        = "synthetic-only"
  }
}
