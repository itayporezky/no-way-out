# The endpoint itself does not tell its address, but its network card does
data "aws_network_interface" "endpoint" {
  id = one(aws_ec2_instance_connect_endpoint.hub.network_interface_ids)
}

# Where terraform/lab, 'range' and scripts/lab-ssh.sh look up the hub. Nothing in it is
# secret.
resource "aws_ssm_parameter" "hub" {
  name        = "/no-way-out/hub"
  description = "Where the hub is"
  type        = "String"

  insecure_value = jsonencode({
    vpc_id            = aws_vpc.hub.id
    route_table_id    = aws_route_table.hub.id
    security_group_id = aws_security_group.hub.id
    endpoint_id       = aws_ec2_instance_connect_endpoint.hub.id
    endpoint_ip       = data.aws_network_interface.endpoint.private_ip
    cidr              = aws_vpc.hub.cidr_block
  })
}

locals {
  ec2       = "arn:aws:ec2:us-east-1:${aws_vpc.hub.owner_id}"
  peerings  = "${local.ec2}:vpc-peering-connection/*"
  of_a_lab  = { "aws:ResourceTag/project" = "no-way-out", "aws:ResourceTag/layer" = "lab" }
  for_a_lab = { "aws:RequestTag/project" = "no-way-out", "aws:RequestTag/layer" = "lab" }
}

# What the daily role may do with the hub. This is here and not in terraform/bootstrap,
# because here it can name the hub by its ID. Which action supports which condition:
# https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html
# https://docs.aws.amazon.com/vpc/latest/peering/security-iam.html
#
# A managed policy, because all inline policies of one role share 10240 characters and those
# of range-operator need most of them. A managed one has 6144 of its own:
# https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html
resource "aws_iam_policy" "operator" {
  name        = "range-use-hub"
  description = "Link labs to the hub and log in through it"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "ssm:GetParameter"
        Resource = aws_ssm_parameter.hub.arn
      },
      {
        Effect   = "Allow"
        Action   = "ec2-instance-connect:OpenTunnel"
        Resource = aws_ec2_instance_connect_endpoint.hub.arn
        Condition = {
          NumericEquals = { "ec2-instance-connect:remotePort" = "22" }
          IpAddress     = { "ec2-instance-connect:privateIpAddress" = aws_vpc_security_group_egress_rule.ssh_to_labs.cidr_ipv4 }
        }
      },

      # AWS checks a new link twice: the link, and the network that asks for it. With both,
      # a lab can be linked to the hub and to nothing else, not even to another lab.
      {
        Effect   = "Allow"
        Action   = "ec2:CreateVpcPeeringConnection"
        Resource = local.peerings
        Condition = {
          StringEquals = local.for_a_lab
          ArnEquals    = { "ec2:AccepterVpc" = aws_vpc.hub.arn }
        }
      },
      {
        Effect    = "Allow"
        Action    = "ec2:CreateVpcPeeringConnection"
        Resource  = "${local.ec2}:vpc/*"
        Condition = { StringEquals = local.of_a_lab }
      },

      # The same for the answer: the network that accepts, and the link
      {
        Effect   = "Allow"
        Action   = "ec2:AcceptVpcPeeringConnection"
        Resource = aws_vpc.hub.arn
      },
      {
        Effect    = "Allow"
        Action    = ["ec2:AcceptVpcPeeringConnection", "ec2:DeleteVpcPeeringConnection"]
        Resource  = local.peerings
        Condition = { StringEquals = local.of_a_lab }
      },

      # AWS has no condition for where a route leads. The settings check reads this table.
      {
        Effect   = "Allow"
        Action   = ["ec2:CreateRoute", "ec2:DeleteRoute"]
        Resource = aws_route_table.hub.arn
      },
    ]
  })
}

# Bootstrap made the role. Removing this layer also removes the access.
resource "aws_iam_role_policy_attachment" "operator" {
  role       = "range-operator"
  policy_arn = aws_iam_policy.operator.arn
}
