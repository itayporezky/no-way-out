variable "budget_email" {
  description = "Address that gets the budget emails."
  type        = string
  sensitive   = true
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

variable "empty_buckets_on_destroy" {
  description = "Set to true only for the final cleanup. It lets destroy delete buckets that still hold files."
  type        = bool
  default     = false
}
