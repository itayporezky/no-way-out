variable "lab_id" {
  description = "Name of this lab. It is in every tag and in the path of the state file."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{2,39}$", var.lab_id))
    error_message = "Use 3 to 40 lowercase letters, digits and dashes."
  }
}

variable "expires_at" {
  description = "When this lab should be gone, such as 2030-01-31T12:00:00Z. Only a tag: nothing here deletes the lab."
  type        = string

  validation {
    condition     = can(formatdate("YYYY", var.expires_at))
    error_message = "Use a UTC time such as 2030-01-31T12:00:00Z."
  }
}

variable "machines" {
  description = "Machines to start, by name. image is the 'image' tag of the image to boot."
  type        = map(object({ image = string }))
  default     = { ai = { image = "base" } }
}

variable "leak" {
  description = "A hole made on purpose, to prove that the checks notice it."
  type        = string
  default     = "none"

  validation {
    condition     = contains(["none", "dns-on"], var.leak)
    error_message = "Use none or dns-on."
  }
}
