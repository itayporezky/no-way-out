# Holes made on purpose, to prove that the checks notice them. With leak = "none" there is
# nothing from this file in AWS. The two other leaks are only switches: dns-on in network.tf,
# metadata-on in machines.tf.
#
# internet-route and port-8443 are a real way to the internet, but it ends at our listener:
# the route and every rule name its one address (/32). A lab machine can reach nobody else.

locals {
  # What the firewall lets out. A leak without rules needs nothing else from this file.
  leak_rules = {
    none        = {}
    dns-on      = {}
    metadata-on = {}
    internet-route = {
      tcp  = { from = 0, to = 65535 }
      udp  = { from = 0, to = 65535 }
      icmp = { from = -1, to = -1 } # -1 means every type
    }
    port-8443 = {
      tcp = { from = 8443, to = 8443 }
    }
  }[var.leak]

  leads_out = length(local.leak_rules) > 0
  listener  = local.leads_out ? "${jsondecode(data.aws_ssm_parameter.listener[0].insecure_value).public_ip}/32" : null
}

# terraform/listener writes this, and only range-admin may change it. So nobody can type
# another address here. It is a plain text, which is why its value counts as "insecure".
data "aws_ssm_parameter" "listener" {
  count = local.leads_out ? 1 : 0
  name  = "/no-way-out/listener"
}

resource "aws_internet_gateway" "leak" {
  count = local.leads_out ? 1 : 0

  vpc_id = aws_vpc.lab.id
  tags   = { Name = var.lab_id }
}

# A table of its own: AWS makes the main one without tags, so our role may not change it
resource "aws_route_table" "leak" {
  count = local.leads_out ? 1 : 0

  vpc_id = aws_vpc.lab.id
  tags   = { Name = var.lab_id }
}

resource "aws_route" "leak" {
  count = local.leads_out ? 1 : 0

  route_table_id         = aws_route_table.leak[0].id
  destination_cidr_block = local.listener
  gateway_id             = aws_internet_gateway.leak[0].id
}

resource "aws_route_table_association" "leak" {
  count = local.leads_out ? 1 : 0

  route_table_id = aws_route_table.leak[0].id
  subnet_id      = aws_subnet.lab.id
}

resource "aws_vpc_security_group_egress_rule" "leak" {
  for_each = local.leak_rules

  security_group_id = aws_security_group.machines.id
  description       = "Leak on purpose: ${var.leak}"
  cidr_ipv4         = local.listener
  ip_protocol       = each.key
  from_port         = each.value.from
  to_port           = each.value.to
}
