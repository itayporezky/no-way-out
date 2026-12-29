# A network that holds one tunnel endpoint and nothing else. Every lab links its own network
# to this one. There is no gateway, no machine and no AWS endpoint, so nobody can use it to
# get anywhere. AWS never passes traffic from one linked network on to another:
# https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-basics.html
resource "aws_vpc" "hub" {
  cidr_block = "10.40.0.0/28" # the smallest network that AWS allows

  enable_dns_support   = false
  enable_dns_hostnames = false

  tags = { Name = "hub" }
}

resource "aws_subnet" "hub" {
  vpc_id     = aws_vpc.hub.id
  cidr_block = aws_vpc.hub.cidr_block

  # The same zone as the labs. Zone names differ between accounts, zone IDs do not.
  availability_zone_id = "use1-az4"

  tags = { Name = "hub" }
}

# Every lab adds one route here, to its own addresses, and takes it away again. So never write
# a "route" block in this resource: OpenTofu would then delete the routes of living labs.
resource "aws_route_table" "hub" {
  vpc_id = aws_vpc.hub.id

  tags = { Name = "hub" }
}

resource "aws_route_table_association" "hub" {
  route_table_id = aws_route_table.hub.id
  subnet_id      = aws_subnet.hub.id
}

# No ingress rule, on purpose: no lab machine may start a connection to the endpoint
resource "aws_security_group" "hub" {
  name        = "hub"
  description = "Tunnel endpoint: may only reach SSH in the labs"
  vpc_id      = aws_vpc.hub.id
}

resource "aws_vpc_security_group_egress_rule" "ssh_to_labs" {
  security_group_id = aws_security_group.hub.id
  description       = "SSH to lab machines"
  cidr_ipv4         = "10.20.0.0/16" # all slots together, see docs/parallel.md
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
}

# AWS needs about five minutes to make one and allows only five in a region. That is why
# all labs share this one.
resource "aws_ec2_instance_connect_endpoint" "hub" {
  subnet_id          = aws_subnet.hub.id
  security_group_ids = [aws_security_group.hub.id]

  # With false, connections come from the endpoint's own address, so the labs only have to
  # trust the endpoint's group. The provider's default is true.
  preserve_client_ip = false

  # The endpoint counts as ready without its rule, but could not reach anything
  depends_on = [aws_vpc_security_group_egress_rule.ssh_to_labs]

  tags = { Name = "hub" }
}
