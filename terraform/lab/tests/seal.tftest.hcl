# Checks that the lab is written sealed, with a fake AWS. No account is needed.
# This reads our code, not the network: experiments/01-sealed-machine.sh tries
# the real thing.

mock_provider "aws" {}

# The fake AWS gives every group the same ID, which would hide a mix-up
override_resource {
  target = aws_security_group.endpoint
  values = { id = "sg-endpoint" }
}
override_resource {
  target = aws_security_group.machines
  values = { id = "sg-machines" }
}

variables {
  lab_id     = "test-lab"
  expires_at = "2030-01-31T12:00:00Z"
}

run "sealed" {
  assert {
    condition     = !aws_vpc.lab.enable_dns_support && !aws_vpc.lab.enable_dns_hostnames
    error_message = "AWS DNS must be off."
  }

  assert {
    condition     = aws_vpc.lab.assign_generated_ipv6_cidr_block != true
    error_message = "The network must have no IPv6 range."
  }

  assert {
    condition = alltrue([
      for machine in aws_instance.machine :
      machine.metadata_options[0].http_endpoint == "disabled"
      && machine.associate_public_ip_address == false
      && machine.instance_initiated_shutdown_behavior == "terminate"
      && machine.vpc_security_group_ids == toset(["sg-machines"])
    ])
    error_message = "Machines need metadata off, no public address, only our group, and must not outlive a shutdown."
  }

  # A test only sees the resources it names, so a new gateway, route or rule
  # would go unnoticed. This reads the code and lists everything it may create.
  assert {
    condition = sort(flatten([
      for file in fileset(path.module, "*.tf") :
      regexall("(?m)^(?:resource|module) \"(\\w+)\"", file("${path.module}/${file}"))
      ])) == tolist([
      "aws_ec2_instance_connect_endpoint",
      "aws_instance",
      "aws_security_group",
      "aws_security_group",
      "aws_subnet",
      "aws_vpc",
      "aws_vpc_security_group_egress_rule",
      "aws_vpc_security_group_ingress_rule",
    ])
    error_message = "The lab creates something new. Check that it opens no way out, then add it to this list."
  }

  assert {
    condition     = aws_vpc_security_group_egress_rule.endpoint_to_machines.security_group_id == "sg-endpoint"
    error_message = "The one outbound rule must belong to the endpoint, not to the machines."
  }

  # Rules can also be written inside the group itself
  assert {
    condition     = length(aws_security_group.machines.egress) == 0
    error_message = "The machines must have no outbound rule."
  }

  assert {
    condition = alltrue([
      for rule in [
        aws_vpc_security_group_egress_rule.endpoint_to_machines,
        aws_vpc_security_group_ingress_rule.machines_from_endpoint,
      ] : rule.ip_protocol == "tcp" && rule.from_port == 22 && rule.to_port == 22
    ])
    error_message = "Only SSH may pass between the endpoint and the machines."
  }

  assert {
    condition = (
      aws_vpc_security_group_egress_rule.endpoint_to_machines.referenced_security_group_id == "sg-machines"
      && aws_vpc_security_group_ingress_rule.machines_from_endpoint.referenced_security_group_id == "sg-endpoint"
      && aws_vpc_security_group_ingress_rule.machines_from_endpoint.security_group_id == "sg-machines"
    )
    error_message = "The endpoint may only reach the machines, and they may only hear from it."
  }

  assert {
    condition = (
      aws_ec2_instance_connect_endpoint.lab.preserve_client_ip == false
      && aws_ec2_instance_connect_endpoint.lab.security_group_ids == toset(["sg-endpoint"])
    )
    error_message = "The endpoint must use its own address and its own group."
  }
}

run "dns_on_changes_only_dns" {
  variables {
    leak = "dns-on"
  }

  assert {
    condition     = aws_vpc.lab.enable_dns_support && !aws_vpc.lab.enable_dns_hostnames
    error_message = "dns-on must turn on the AWS DNS server and nothing else about names."
  }

  # The fake AWS cannot show which resources a change touches. The code can: the
  # variable is used in one place, and the check above says which one.
  assert {
    condition = length(flatten([
      for file in setsubtract(fileset(path.module, "*.tf"), ["variables.tf"]) :
      regexall("var\\.leak", file("${path.module}/${file}"))
    ])) == 1
    error_message = "Only the DNS switch may depend on the leak variable."
  }
}

run "unknown_leak_is_refused" {
  command = plan

  variables {
    leak = "everything"
  }

  expect_failures = [var.leak]
}
