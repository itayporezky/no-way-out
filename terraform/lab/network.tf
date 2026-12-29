# A network with no way out: no internet gateway, NAT, IPv6 range or endpoints to AWS
# services. The only way in is the link to the hub (hub.tf). leaks.tf can make a hole in it,
# on purpose.
#
# AWS also makes a default security group in every VPC. It has no tags, so our
# role may not change it, not even to empty it. That does not matter: a group
# only does something for what is attached to it, and nothing here is. The
# machines name their own groups, and the role may not launch a machine into a
# group without our tags.

resource "aws_vpc" "lab" {
  # Every slot has its own range, because all labs are linked to one hub at the same time
  cidr_block = "10.20.${var.slot}.0/24"

  # The AWS DNS server answers inside every network, and firewall rules do not
  # apply to it. It looks up public names, so secrets could leave inside a name.
  # This switch is the only way to turn it off.
  enable_dns_support   = var.leak == "dns-on"
  enable_dns_hostnames = false

  tags = { Name = var.lab_id }
}

resource "aws_subnet" "lab" {
  vpc_id     = aws_vpc.lab.id
  cidr_block = aws_vpc.lab.cidr_block

  # Without this AWS picks a zone, and one zone in us-east-1 has no t3 machines.
  # Zone names differ between accounts, zone IDs do not.
  availability_zone_id = "use1-az4"

  tags = { Name = var.lab_id }
}

# --- The machines

# Group names start with "lab-" because AWS refuses names that start with "sg-", and
# someone may call a lab that.
#
# No egress rule, on purpose. AWS gives a new group an "allow everything out"
# rule, and the provider removes it when it creates the group. Replies to SSH
# still get back, because security groups remember connections.
resource "aws_security_group" "machines" {
  name        = "lab-${var.lab_id}-machines"
  description = "Lab machines: SSH from the tunnel endpoint, nothing out"
  vpc_id      = aws_vpc.lab.id
}

# --- Between the machines: only what the lab file allows

# One group per machine, so that a rule can name exactly one machine at each end.
# Without rules it allows nothing.
resource "aws_security_group" "machine" {
  for_each = var.machines

  name        = "lab-${var.lab_id}-machine-${each.key}"
  description = "Only ${each.key}: the connections that the lab file allows"
  vpc_id      = aws_vpc.lab.id
}

locals {
  allow = { for rule in var.allow : "${rule.from}/${rule.to}/${rule.protocol}/${rule.port}" => rule }
}

# Each connection needs a rule at both ends. The way out names the one address of the
# receiver. With its group instead, AWS Network Access Analyzer reports a path to the hub:
# it does not look up who is in the group. docs/analyzer.md has the example.
resource "aws_vpc_security_group_egress_rule" "allowed" {
  for_each = local.allow

  security_group_id = aws_security_group.machine[each.value.from].id
  description       = "To ${each.value.to}"
  cidr_ipv4         = "${aws_instance.machine[each.value.to].private_ip}/32"
  ip_protocol       = each.value.protocol
  from_port         = each.value.port
  to_port           = each.value.port
}

resource "aws_vpc_security_group_ingress_rule" "allowed" {
  for_each = local.allow

  security_group_id            = aws_security_group.machine[each.value.to].id
  description                  = "From ${each.value.from}"
  referenced_security_group_id = aws_security_group.machine[each.value.from].id
  ip_protocol                  = each.value.protocol
  from_port                    = each.value.port
  to_port                      = each.value.port
}
