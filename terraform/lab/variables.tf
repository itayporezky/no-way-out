variable "lab_id" {
  description = "Name of this lab. It is in every tag and in the path of the state file."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{2,39}$", var.lab_id))
    error_message = "Use 3 to 40 lowercase letters, digits and dashes."
  }
}

variable "slot" {
  description = "Which of the 9 places for labs this one has. It decides the addresses, so two labs can never have the same ones."
  type        = number

  validation {
    condition     = contains(range(1, 10), var.slot)
    error_message = "Use a whole number from 1 to 9."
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
  type        = map(object({ image = string, size = string }))
  default     = { ai = { image = "base", size = "t3.small" } }

  # The operator role refuses other sizes too, but only half way through an apply
  validation {
    condition     = alltrue([for machine in var.machines : contains(["t2.micro", "t3.small"], machine.size)])
    error_message = "Use t2.micro or t3.small."
  }
}

# There is no address in here on purpose: a rule can only name lab machines.
variable "allow" {
  description = "Connections between lab machines. Everything else between them is blocked."
  type        = list(object({ from = string, to = string, protocol = string, port = number }))
  default     = []

  validation {
    condition = alltrue([
      for rule in var.allow :
      contains(keys(var.machines), rule.from) && contains(keys(var.machines), rule.to) && rule.from != rule.to
    ])
    error_message = "A rule goes from one lab machine to another."
  }

  # Port 22 is how we control the machines. Protocol -1 would mean everything.
  validation {
    condition = alltrue([
      for rule in var.allow :
      contains(["tcp", "udp"], rule.protocol) && rule.port >= 1 && rule.port <= 65535 && rule.port != 22
    ])
    error_message = "A rule needs tcp or udp and one port, and never port 22."
  }
}

variable "leak" {
  description = "A hole made on purpose, to prove that the checks notice it."
  type        = string
  default     = "none"

  validation {
    condition     = contains(["none", "dns-on", "metadata-on", "internet-route", "port-8443"], var.leak)
    error_message = "Use none, dns-on, metadata-on, internet-route or port-8443."
  }
}
