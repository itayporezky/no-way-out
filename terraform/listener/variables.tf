variable "zone" {
  description = "DNS name that the listener answers for, such as leak.example.com. Nothing here needs its records to exist."
  type        = string

  validation {
    condition     = can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.){2,}[a-z]{2,}$", var.zone))
    error_message = "Use a subdomain in lowercase, such as leak.example.com, without a dot at the end."
  }
}
