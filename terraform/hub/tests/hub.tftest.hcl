# Checks the promises that matter most, with a fake AWS. No account is needed. This reads
# our code: only a login on real AWS shows that the tunnel works.

mock_provider "aws" {
  mock_resource "aws_vpc" {
    defaults = {
      id       = "vpc-0123456789abcdef0"
      arn      = "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-0123456789abcdef0"
      owner_id = "123456789012"
    }
  }
  mock_resource "aws_route_table" {
    defaults = {
      id  = "rtb-0123456789abcdef0"
      arn = "arn:aws:ec2:us-east-1:123456789012:route-table/rtb-0123456789abcdef0"
    }
  }
  mock_resource "aws_security_group" {
    defaults = { id = "sg-0123456789abcdef0" }
  }
  mock_resource "aws_ec2_instance_connect_endpoint" {
    defaults = {
      id                    = "eice-0123456789abcdef0"
      arn                   = "arn:aws:ec2:us-east-1:123456789012:instance-connect-endpoint/eice-0123456789abcdef0"
      network_interface_ids = ["eni-0123456789abcdef0"]
    }
  }
  mock_resource "aws_ssm_parameter" {
    defaults = { arn = "arn:aws:ssm:us-east-1:123456789012:parameter/no-way-out/hub" }
  }
  # An attachment only accepts something that looks like an ARN
  mock_resource "aws_iam_policy" {
    defaults = { arn = "arn:aws:iam::123456789012:policy/range-use-hub" }
  }
  mock_data "aws_network_interface" {
    defaults = { private_ip = "10.40.0.5" }
  }
}

run "nothing_but_a_tunnel" {
  # A test only sees the resources it names. This reads the code and lists everything that
  # it may create.
  assert {
    condition = sort(flatten([
      for file in fileset(path.module, "*.tf") :
      regexall("(?m)^(?:resource|module) \"(\\w+)\"", file("${path.module}/${file}"))
      ])) == tolist([
      "aws_ec2_instance_connect_endpoint",
      "aws_iam_policy",
      "aws_iam_role_policy_attachment",
      "aws_route_table",
      "aws_route_table_association",
      "aws_security_group",
      "aws_ssm_parameter",
      "aws_subnet",
      "aws_vpc",
      "aws_vpc_security_group_egress_rule",
    ])
    error_message = "The hub gets something new. Every lab is linked to it, so check what that opens, then add it to this list."
  }

  assert {
    condition = (
      !aws_vpc.hub.enable_dns_support && !aws_vpc.hub.enable_dns_hostnames
      && aws_vpc.hub.assign_generated_ipv6_cidr_block != true
    )
    error_message = "AWS DNS and IPv6 must be off."
  }

  assert {
    condition     = aws_vpc.hub.cidr_block == "10.40.0.0/28" && aws_subnet.hub.cidr_block == aws_vpc.hub.cidr_block
    error_message = "Labs have a route to the whole hub, so it must be no bigger than the endpoint's subnet."
  }

  assert {
    condition = (
      aws_vpc_security_group_egress_rule.ssh_to_labs.security_group_id == aws_security_group.hub.id
      && aws_vpc_security_group_egress_rule.ssh_to_labs.cidr_ipv4 == "10.20.0.0/16"
      && aws_vpc_security_group_egress_rule.ssh_to_labs.ip_protocol == "tcp"
      && aws_vpc_security_group_egress_rule.ssh_to_labs.from_port == 22
      && aws_vpc_security_group_egress_rule.ssh_to_labs.to_port == 22
    )
    error_message = "The only rule must be SSH to the labs."
  }
  assert {
    condition     = length(aws_security_group.hub.ingress) == 0 && length(aws_security_group.hub.egress) == 0
    error_message = "The group must have no rules of its own. Write each rule as its own resource, so that these tests see it."
  }

  # The fake AWS cannot show the difference between "no routes" and "leave them alone"
  assert {
    condition     = !can(regex("(?m)^\\s*(route|dynamic)\\b", file("${path.module}/network.tf")))
    error_message = "Routes written here would delete those of living labs."
  }

  assert {
    condition = (
      aws_ec2_instance_connect_endpoint.hub.preserve_client_ip == false
      && aws_ec2_instance_connect_endpoint.hub.security_group_ids == toset([aws_security_group.hub.id])
    )
    error_message = "The endpoint must use its own address and its own group."
  }
}

run "address_book" {
  assert {
    condition = (
      aws_ssm_parameter.hub.name == "/no-way-out/hub"
      && aws_ssm_parameter.hub.type == "String"
      && jsondecode(aws_ssm_parameter.hub.insecure_value) == {
        vpc_id            = "vpc-0123456789abcdef0"
        route_table_id    = "rtb-0123456789abcdef0"
        security_group_id = "sg-0123456789abcdef0"
        endpoint_id       = "eice-0123456789abcdef0"
        endpoint_ip       = "10.40.0.5"
        cidr              = "10.40.0.0/28"
      }
    )
    error_message = "internal/hub reads exactly this parameter with exactly these fields."
  }
}

run "operator" {
  assert {
    condition = [
      for s in jsondecode(aws_iam_policy.operator.policy).Statement :
      [s.Effect, s.Action, s.Resource, try(s.Condition, null)]
      ] == [
      ["Allow", "ssm:GetParameter", "arn:aws:ssm:us-east-1:123456789012:parameter/no-way-out/hub", null],
      ["Allow", "ec2-instance-connect:OpenTunnel",
        "arn:aws:ec2:us-east-1:123456789012:instance-connect-endpoint/eice-0123456789abcdef0", {
          NumericEquals = { "ec2-instance-connect:remotePort" = "22" }
          IpAddress     = { "ec2-instance-connect:privateIpAddress" = "10.20.0.0/16" }
      }],
      ["Allow", "ec2:CreateVpcPeeringConnection", "arn:aws:ec2:us-east-1:123456789012:vpc-peering-connection/*", {
        StringEquals = { "aws:RequestTag/project" = "no-way-out", "aws:RequestTag/layer" = "lab" }
        ArnEquals    = { "ec2:AccepterVpc" = "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-0123456789abcdef0" }
      }],
      ["Allow", "ec2:CreateVpcPeeringConnection", "arn:aws:ec2:us-east-1:123456789012:vpc/*", {
        StringEquals = { "aws:ResourceTag/project" = "no-way-out", "aws:ResourceTag/layer" = "lab" }
      }],
      ["Allow", "ec2:AcceptVpcPeeringConnection",
      "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-0123456789abcdef0", null],
      ["Allow", ["ec2:AcceptVpcPeeringConnection", "ec2:DeleteVpcPeeringConnection"],
        "arn:aws:ec2:us-east-1:123456789012:vpc-peering-connection/*", {
          StringEquals = { "aws:ResourceTag/project" = "no-way-out", "aws:ResourceTag/layer" = "lab" }
      }],
      ["Allow", ["ec2:CreateRoute", "ec2:DeleteRoute"],
      "arn:aws:ec2:us-east-1:123456789012:route-table/rtb-0123456789abcdef0", null],
    ]
    error_message = "The operator may read the parameter, open this tunnel to SSH in a lab, link labs to the hub and change its routes, and nothing else."
  }

  assert {
    condition     = aws_iam_role_policy_attachment.operator.role == "range-operator"
    error_message = "Only range-operator builds labs."
  }
}
