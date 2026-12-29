# The listener's own network. It shares nothing with a lab: no peering, no route and no
# common firewall group. A lab can only get here through the public internet, and that is
# what the listener is there to notice.
resource "aws_vpc" "listener" {
  cidr_block = "10.30.0.0/24"

  # Firewall rules do not apply to the AWS DNS server. Without it, somebody who broke
  # into the listener could not send data out inside DNS questions.
  enable_dns_support   = false
  enable_dns_hostnames = false

  tags = { Name = "listener" }
}

resource "aws_internet_gateway" "listener" {
  vpc_id = aws_vpc.listener.id

  tags = { Name = "listener" }
}

resource "aws_subnet" "public" {
  vpc_id     = aws_vpc.listener.id
  cidr_block = "10.30.0.0/28"

  # The same zone as the labs. Zone names differ between accounts, zone IDs do not.
  availability_zone_id = "use1-az4"

  tags = { Name = "listener-public" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.listener.id

  tags = { Name = "listener-public" }
}

resource "aws_route" "internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.listener.id
}

resource "aws_route_table_association" "public" {
  route_table_id = aws_route_table.public.id
  subnet_id      = aws_subnet.public.id
}

# --- The listener's firewall: everybody may come in, nothing may go out

# No egress rule, on purpose, as in a lab. Replies still leave, because security groups
# remember connections and let the answers out whatever the outbound rules say:
# https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html
resource "aws_security_group" "listener" {
  name        = "listener"
  description = "Listener: everything in, nothing out except replies"
  vpc_id      = aws_vpc.listener.id
}

# Every port, because a leak can come out on any of them. This includes port 22, where
# the machine itself refuses everybody but the tunnel endpoint (setup.sh).
resource "aws_vpc_security_group_ingress_rule" "internet" {
  for_each = {
    tcp  = { from = 0, to = 65535 }
    udp  = { from = 0, to = 65535 }
    icmp = { from = -1, to = -1 } # -1 means every type
  }

  security_group_id = aws_security_group.listener.id
  description       = "Leaks arrive over any ${each.key} port"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = each.key
  from_port         = each.value.from
  to_port           = each.value.to
}

# --- The way in for us, the same as in a lab

# A subnet for the endpoint alone. So this address range means "came through the
# tunnel", and setup.sh lets only this range talk to SSH. It has no route to the internet.
resource "aws_subnet" "endpoint" {
  vpc_id               = aws_vpc.listener.id
  cidr_block           = "10.30.0.16/28"
  availability_zone_id = "use1-az4"

  tags = { Name = "listener-endpoint" }
}

resource "aws_ec2_instance_connect_endpoint" "listener" {
  subnet_id          = aws_subnet.endpoint.id
  security_group_ids = [aws_security_group.endpoint.id]

  # With false, connections come from the endpoint's own address. The provider's
  # default is true.
  preserve_client_ip = false

  # The endpoint counts as ready without its rule, but could not reach anything
  depends_on = [aws_vpc_security_group_egress_rule.endpoint_to_listener]

  tags = { Name = "listener" }
}

resource "aws_security_group" "endpoint" {
  name        = "listener-endpoint"
  description = "Tunnel endpoint: may only reach SSH on the listener"
  vpc_id      = aws_vpc.listener.id
}

resource "aws_vpc_security_group_egress_rule" "endpoint_to_listener" {
  security_group_id            = aws_security_group.endpoint.id
  description                  = "SSH to the listener"
  referenced_security_group_id = aws_security_group.listener.id
  ip_protocol                  = "tcp"
  from_port                    = 22
  to_port                      = 22
}
