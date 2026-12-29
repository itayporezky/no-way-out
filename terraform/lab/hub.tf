# The only way in: a link ("VPC peering") to the hub network, which holds the tunnel endpoint
# that all labs share. Our login goes laptop -> endpoint -> link -> port 22 of a machine.
#
# It is not a way out. The hub has no gateway, AWS never passes traffic on from one linked
# network to the next, and the machines may not start connections at all (network.tf).

# terraform/hub writes this, and only range-admin may change it. So nobody can type another
# network or a wider range here. It is a plain text, which is why its value counts as
# "insecure".
data "aws_ssm_parameter" "hub" {
  name = "/no-way-out/hub"
}

locals {
  hub = jsondecode(data.aws_ssm_parameter.hub.insecure_value)
}

# The lab asks for the link, and the hub accepts at once, because both are in our account
resource "aws_vpc_peering_connection" "hub" {
  vpc_id      = aws_vpc.lab.id
  peer_vpc_id = local.hub.vpc_id
  auto_accept = true

  tags = { Name = var.lab_id }
}

# A table of our own: AWS makes the main one without tags, so our role may not change it.
# A leak adds its route here too.
resource "aws_route_table" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = var.lab_id }
}

resource "aws_route_table_association" "lab" {
  route_table_id = aws_route_table.lab.id
  subnet_id      = aws_subnet.lab.id
}

# Replies to the endpoint. The whole hub is only the endpoint's own subnet.
resource "aws_route" "to_hub" {
  route_table_id            = aws_route_table.lab.id
  destination_cidr_block    = local.hub.cidr
  vpc_peering_connection_id = aws_vpc_peering_connection.hub.id
}

# The one thing of a lab that is outside its own network. If it stays behind, the next lab
# in this slot cannot add its own, so docs/deletion.md says who else removes it.
resource "aws_route" "from_hub" {
  route_table_id            = local.hub.route_table_id
  destination_cidr_block    = aws_vpc.lab.cidr_block
  vpc_peering_connection_id = aws_vpc_peering_connection.hub.id
}

resource "aws_vpc_security_group_ingress_rule" "machines_from_hub" {
  security_group_id            = aws_security_group.machines.id
  description                  = "SSH from the tunnel endpoint"
  referenced_security_group_id = local.hub.security_group_id
  ip_protocol                  = "tcp"
  from_port                    = 22
  to_port                      = 22

  # AWS accepts a group of another network only while the link is active:
  # https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-security-groups.html
  depends_on = [aws_vpc_peering_connection.hub]
}
