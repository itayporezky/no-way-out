variable "budget_email" {
  description = "Address that gets the budget emails."
  type        = string
  sensitive   = true
}

variable "mfa_device_name" {
  description = "Name given to the owner's authenticator app in the AWS console."
  type        = string
  default     = "owner"
}

variable "github_subject" {
  description = <<-EOT
    The one GitHub Actions token subject that may use range-operator, such as
    repo:OWNER@OWNER_ID/REPO@REPO_ID:ref:refs/heads/main
    Null means GitHub gets no access at all.
  EOT
  type        = string
  default     = null

  # GitHub has put the numeric IDs in the subject of new repositories since
  # 15 July 2026, so a deleted and re-registered name cannot take over the role.
  validation {
    condition = var.github_subject == null || can(regex(
      "^repo:[\\w.-]+@[0-9]+/[\\w.-]+@[0-9]+:ref:refs/heads/main$", var.github_subject
    ))
    error_message = "Use repo:OWNER@OWNER_ID/REPO@REPO_ID:ref:refs/heads/main, with no wildcards."
  }
}

# Both below are one per account. If something older already made one, use it as it
# is. Importing it would change its tags, and the final destroy would delete it.

variable "create_github_provider" {
  description = "Set to false if the account already has an identity provider for GitHub Actions."
  type        = bool
  default     = true
}

variable "create_instance_connect_role" {
  description = "Set to false if the account already has AWSServiceRoleForEC2InstanceConnect."
  type        = bool
  default     = true
}

variable "empty_buckets_on_destroy" {
  description = "Set to true only for the final cleanup. It lets destroy delete buckets that still hold files."
  type        = bool
  default     = false
}
