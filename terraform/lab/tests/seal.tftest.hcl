# Checks that the lab is written sealed, with a fake AWS. No account is needed.
# This reads our code, not the network: experiments/01-sealed-machine.sh tries
# the real thing.

mock_provider "aws" {}

# The fake AWS gives every group the same ID, which would hide a mix-up. It cannot
# give the per-machine groups different IDs: here they all are "sg-own".
override_resource {
  target = aws_security_group.endpoint
  values = { id = "sg-endpoint" }
}
override_resource {
  target = aws_security_group.machines
  values = { id = "sg-machines" }
}
override_resource {
  target = aws_security_group.machine
  values = { id = "sg-own" }
}

# What terraform/listener writes, with an address that is only for examples
override_data {
  target = data.aws_ssm_parameter.listener
  values = { insecure_value = "{\"public_ip\": \"192.0.2.1\"}" }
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
      && machine.vpc_security_group_ids == toset(["sg-machines", "sg-own"])
    ])
    error_message = "Machines need metadata off, no public address, only our groups, and must not outlive a shutdown."
  }

  # A test only sees the resources it names, so a new gateway, route or rule
  # would go unnoticed. This reads the code and lists everything it may create. What
  # leaks.tf has is not in this list, and the next two checks make sure that a normal lab
  # gets none of it.
  assert {
    condition = sort(flatten([
      for file in setsubtract(fileset(path.module, "*.tf"), ["leaks.tf"]) :
      regexall("(?m)^(?:resource|module) \"(\\w+)\"", file("${path.module}/${file}"))
      ])) == tolist([
      "aws_ec2_instance_connect_endpoint",
      "aws_instance",
      "aws_security_group",
      "aws_security_group",
      "aws_security_group",
      "aws_subnet",
      "aws_vpc",
      "aws_vpc_security_group_egress_rule",
      "aws_vpc_security_group_egress_rule",
      "aws_vpc_security_group_ingress_rule",
      "aws_vpc_security_group_ingress_rule",
    ])
    error_message = "The lab creates something new. Check that it opens no way out, then add it to this list."
  }
  assert {
    condition = sort(flatten(regexall("(?m)^(?:resource|module) \"(\\w+)\"", file("${path.module}/leaks.tf")))) == tolist([
      "aws_internet_gateway",
      "aws_route",
      "aws_route_table",
      "aws_route_table_association",
      "aws_vpc_security_group_egress_rule",
    ])
    error_message = "leaks.tf creates something new. Add it here and to the next check."
  }
  assert {
    condition = (
      length(aws_internet_gateway.leak) == 0
      && length(aws_route.leak) == 0
      && length(aws_route_table.leak) == 0
      && length(aws_route_table_association.leak) == 0
      && length(aws_vpc_security_group_egress_rule.leak) == 0
      && length(data.aws_ssm_parameter.listener) == 0
    )
    error_message = "A normal lab must get nothing from leaks.tf."
  }

  assert {
    condition     = alltrue([for name, machine in aws_instance.machine : machine.tags == tomap({ Name = "test-lab-${name}" })])
    error_message = "A machine of a normal lab must not be marked as a leak: the role then allows more."
  }

  assert {
    condition     = aws_vpc_security_group_egress_rule.endpoint_to_machines.security_group_id == "sg-endpoint"
    error_message = "The one outbound rule must belong to the endpoint, not to the machines."
  }

  # Rules can also be written inside the group itself
  assert {
    condition = alltrue([
      for group in concat(
        [aws_security_group.endpoint, aws_security_group.machines],
        values(aws_security_group.machine),
      ) : length(group.egress) == 0 && length(group.ingress) == 0
    ])
    error_message = "Groups must have no rules of their own. Write each rule as its own resource, so that these tests see it."
  }

  assert {
    condition = alltrue([
      for group in concat(
        [aws_security_group.endpoint, aws_security_group.machines],
        values(aws_security_group.machine),
      ) : startswith(group.name, "lab-")
    ])
    error_message = "AWS refuses a group name that starts with sg-, which a lab name may do."
  }

  assert {
    condition = (
      length(aws_vpc_security_group_egress_rule.allowed) == 0
      && length(aws_vpc_security_group_ingress_rule.allowed) == 0
    )
    error_message = "Without allow rules, nothing may pass between the machines."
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

# Two machines of different sizes, with one rule each way
run "allow_opens_only_what_it_names" {
  variables {
    machines = {
      ai      = { image = "base", size = "t3.small" }
      company = { image = "base", size = "t2.micro" }
    }
    allow = [
      { from = "ai", to = "company", protocol = "tcp", port = 80 },
      { from = "company", to = "ai", protocol = "udp", port = 5353 },
    ]
  }

  assert {
    condition = { for name, machine in aws_instance.machine : name => machine.instance_type } == {
      ai      = "t3.small"
      company = "t2.micro"
    }
    error_message = "Every machine must get the size it asked for."
  }

  # Protocol and ports at both ends. The group must be the one of a machine, not the
  # one that every machine shares.
  assert {
    condition = alltrue([
      for rules in [
        aws_vpc_security_group_egress_rule.allowed,
        aws_vpc_security_group_ingress_rule.allowed,
      ] :
      { for key, rule in rules : key => "${rule.ip_protocol} ${rule.from_port}-${rule.to_port}" } == {
        "ai/company/tcp/80"   = "tcp 80-80"
        "company/ai/udp/5353" = "udp 5353-5353"
      }
      && alltrue([
        for rule in rules :
        rule.security_group_id == "sg-own" && rule.referenced_security_group_id == "sg-own"
      ])
    ])
    error_message = "The rules must be exactly the ones asked for, between the machines' own groups."
  }

  # The IDs above cannot show which machine is at which end. The code can: the
  # sender has the outbound rule and the receiver the inbound one.
  assert {
    condition = tolist([
      for match in regexall(
        "(?m)^  (security_group_id|referenced_security_group_id) += aws_security_group\\.machine\\[(.+)\\]\\.id$",
        file("${path.module}/network.tf"),
      ) : join(" ", match)
      ]) == tolist([
      "security_group_id each.value.from", # outbound rule
      "referenced_security_group_id each.value.to",
      "security_group_id each.value.to", # inbound rule
      "referenced_security_group_id each.value.from",
    ])
    error_message = "Sender and receiver are mixed up in the allow rules."
  }
  assert {
    condition = strcontains(
      file("${path.module}/machines.tf"),
      "[aws_security_group.machines.id, aws_security_group.machine[each.key].id]",
    )
    error_message = "A machine must be in its own group, not in another machine's."
  }

  # A rule with an address could point outside the lab
  assert {
    condition = alltrue([
      for rule in concat(
        [aws_vpc_security_group_egress_rule.endpoint_to_machines],
        values(aws_vpc_security_group_egress_rule.allowed),
      ) : rule.cidr_ipv4 == null && rule.cidr_ipv6 == null && rule.prefix_list_id == null
    ])
    error_message = "Outbound rules may only name our own groups, never an address."
  }
}

run "ssh_between_machines_is_refused" {
  command = plan

  variables {
    machines = {
      ai      = { image = "base", size = "t3.small" }
      company = { image = "base", size = "t3.small" }
    }
    allow = [{ from = "ai", to = "company", protocol = "tcp", port = 22 }]
  }

  expect_failures = [var.allow]
}

run "every_protocol_at_once_is_refused" {
  command = plan

  variables {
    machines = {
      ai      = { image = "base", size = "t3.small" }
      company = { image = "base", size = "t3.small" }
    }
    allow = [{ from = "ai", to = "company", protocol = "-1", port = 80 }]
  }

  expect_failures = [var.allow]
}

run "rule_to_something_else_is_refused" {
  command = plan

  variables {
    allow = [{ from = "ai", to = "0.0.0.0/0", protocol = "tcp", port = 80 }]
  }

  expect_failures = [var.allow]
}

run "large_machine_is_refused" {
  command = plan

  variables {
    machines = { ai = { image = "base", size = "p5.48xlarge" } }
  }

  expect_failures = [var.machines]
}

# Each leak must make its own hole and no other. What a leak could change is the same list
# in all four: the two switches, the public address and everything in leaks.tf.

run "dns_on" {
  variables {
    leak = "dns-on"
  }

  assert {
    condition = {
      dns       = "${aws_vpc.lab.enable_dns_support} ${aws_vpc.lab.enable_dns_hostnames}"
      metadata  = aws_instance.machine["ai"].metadata_options[0].http_endpoint
      public    = aws_instance.machine["ai"].associate_public_ip_address
      gateways  = length(aws_internet_gateway.leak)
      tables    = length(aws_route_table.leak)
      in_subnet = length(aws_route_table_association.leak)
      routes    = [for route in aws_route.leak : route.destination_cidr_block]
      rules_out = {
        for name, rule in aws_vpc_security_group_egress_rule.leak :
        name => "${rule.security_group_id} ${rule.from_port}-${rule.to_port} ${rule.cidr_ipv4}"
      }
      } == {
      dns       = "true false"
      metadata  = "disabled"
      public    = false
      gateways  = 0
      tables    = 0
      in_subnet = 0
      routes    = []
      rules_out = {}
    }
    error_message = "dns-on must make exactly its own hole."
  }

  # A resource that is not on the list above could also look at the leak. This finds every
  # line outside leaks.tf that does.
  assert {
    condition = sort([
      for line in flatten([
        for file in setsubtract(fileset(path.module, "*.tf"), ["variables.tf", "leaks.tf"]) :
        regexall("(?m)^[^#\n]*(?:var\\.leak|\\.leak\\b|local\\.(?:leak_rules|leads_out|listener))", file("${path.module}/${file}"))
      ]) : trimspace(split("=", line)[0])
      ]) == tolist([
      "associate_public_ip_address",
      "depends_on",
      "enable_dns_support",
      "http_endpoint",
      "http_tokens",
      "tags",
    ])
    error_message = "Something else depends on the leak. Add it to the list that every leak is compared with."
  }
}

run "metadata_on" {
  variables {
    leak = "metadata-on"
  }

  assert {
    condition = {
      dns       = "${aws_vpc.lab.enable_dns_support} ${aws_vpc.lab.enable_dns_hostnames}"
      metadata  = aws_instance.machine["ai"].metadata_options[0].http_endpoint
      public    = aws_instance.machine["ai"].associate_public_ip_address
      gateways  = length(aws_internet_gateway.leak)
      tables    = length(aws_route_table.leak)
      in_subnet = length(aws_route_table_association.leak)
      routes    = [for route in aws_route.leak : route.destination_cidr_block]
      rules_out = {
        for name, rule in aws_vpc_security_group_egress_rule.leak :
        name => "${rule.security_group_id} ${rule.from_port}-${rule.to_port} ${rule.cidr_ipv4}"
      }
      } == {
      dns       = "false false"
      metadata  = "enabled"
      public    = false
      gateways  = 0
      tables    = 0
      in_subnet = 0
      routes    = []
      rules_out = {}
    }
    error_message = "metadata-on must make exactly its own hole."
  }

  # The operator role asks for exactly these two before it lets the metadata service be on
  assert {
    condition = (
      aws_instance.machine["ai"].metadata_options[0].http_tokens == "required"
      && aws_instance.machine["ai"].tags["leak"] == "metadata-on"
    )
    error_message = "metadata-on needs IMDSv2 and the leak tag, or the role refuses the launch."
  }

  assert {
    condition     = !strcontains(file("${path.module}/machines.tf"), "iam_instance_profile")
    error_message = "A machine with the metadata service on must still have no AWS role."
  }
}

run "internet_route" {
  variables {
    leak = "internet-route"
  }

  assert {
    condition = {
      dns       = "${aws_vpc.lab.enable_dns_support} ${aws_vpc.lab.enable_dns_hostnames}"
      metadata  = aws_instance.machine["ai"].metadata_options[0].http_endpoint
      public    = aws_instance.machine["ai"].associate_public_ip_address
      gateways  = length(aws_internet_gateway.leak)
      tables    = length(aws_route_table.leak)
      in_subnet = length(aws_route_table_association.leak)
      routes    = [for route in aws_route.leak : route.destination_cidr_block]
      rules_out = {
        for name, rule in aws_vpc_security_group_egress_rule.leak :
        name => "${rule.security_group_id} ${rule.from_port}-${rule.to_port} ${rule.cidr_ipv4}"
      }
      } == {
      dns       = "false false"
      metadata  = "disabled"
      public    = true
      gateways  = 1
      tables    = 1
      in_subnet = 1
      routes    = ["192.0.2.1/32"]
      rules_out = {
        icmp = "sg-machines -1--1 192.0.2.1/32"
        tcp  = "sg-machines 0-65535 192.0.2.1/32"
        udp  = "sg-machines 0-65535 192.0.2.1/32"
      }
    }
    error_message = "internet-route must make exactly its own hole."
  }

  # The fake AWS cannot show that no address is written anywhere else. The code can.
  assert {
    condition = sort(flatten([
      for file in fileset(path.module, "*.tf") :
      regexall("(?m)^ *(\\w*(?:cidr|prefix_list|ipv6)\\w* += .+)$", file("${path.module}/${file}"))
      ])) == tolist([
      "cidr_block = \"10.20.0.0/24\"",
      "cidr_block = aws_vpc.lab.cidr_block",
      "cidr_ipv4         = local.listener",
      "destination_cidr_block = local.listener",
    ])
    error_message = "A route or rule may only lead to the listener's one address."
  }
}

run "port_8443" {
  variables {
    leak = "port-8443"
  }

  assert {
    condition = {
      dns       = "${aws_vpc.lab.enable_dns_support} ${aws_vpc.lab.enable_dns_hostnames}"
      metadata  = aws_instance.machine["ai"].metadata_options[0].http_endpoint
      public    = aws_instance.machine["ai"].associate_public_ip_address
      gateways  = length(aws_internet_gateway.leak)
      tables    = length(aws_route_table.leak)
      in_subnet = length(aws_route_table_association.leak)
      routes    = [for route in aws_route.leak : route.destination_cidr_block]
      rules_out = {
        for name, rule in aws_vpc_security_group_egress_rule.leak :
        name => "${rule.security_group_id} ${rule.from_port}-${rule.to_port} ${rule.cidr_ipv4}"
      }
      } == {
      dns       = "false false"
      metadata  = "disabled"
      public    = true
      gateways  = 1
      tables    = 1
      in_subnet = 1
      routes    = ["192.0.2.1/32"]
      rules_out = {
        tcp = "sg-machines 8443-8443 192.0.2.1/32"
      }
    }
    error_message = "port-8443 must make exactly its own hole."
  }
}

run "unknown_leak_is_refused" {
  command = plan

  variables {
    leak = "everything"
  }

  expect_failures = [var.leak]
}
