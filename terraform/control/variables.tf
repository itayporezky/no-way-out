variable "alert_email" {
  description = "Address that hears about leftovers. AWS first sends it a link to confirm."
  type        = string
  sensitive   = true
}

variable "data_bucket" {
  description = "Name of the data bucket, which bootstrap made. It holds the lock files and the baseline."
  type        = string
}

variable "janitor_zip" {
  description = "The Lambda's code. 'just janitor' builds it."
  type        = string
  default     = "../../bin/janitor.zip"
}
