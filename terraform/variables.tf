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

variable "daily_quota_gb" {
  description = "Daily Log Analytics ingestion cap in GB. Defaults to 1 to bound lab cost (matches infra/ Bicep); -1 means no cap. A cap drops data once hit, so raise it deliberately."
  type        = number
  default     = 1

  validation {
    condition     = var.daily_quota_gb == -1 || var.daily_quota_gb > 0
    error_message = "daily_quota_gb must be -1 (no cap) or a positive number of GB."
  }
}

variable "allowed_https_source_prefix" {
  description = "Source prefix allowed to reach 443 through the NSG. Defaults to VirtualNetwork so attaching the NSG never exposes 443 to the internet by accident; set a specific CIDR (or * only for a deliberately public HTTPS service) explicitly."
  type        = string
  default     = "VirtualNetwork"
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
