# Checks that the lab is written sealed, with a fake AWS. No account is needed.
# This reads our code, not the network: experiments/01-sealed-machine.sh tries
# the real thing.

mock_provider "aws" {}

# The fake AWS gives every group the same ID, which would hide a mix-up. It cannot
# give the per-machine groups different IDs: here they all are "sg-own".
override_resource {
  target = aws_security_group.machines
  values = { id = "sg-machines" }
}
override_resource {
  target = aws_security_group.machine
  values = { id = "sg-own" }
}

override_resource {
  target = aws_instance.machine
  values = { private_ip = "10.20.3.9" }
}
override_resource {
  target = aws_vpc.lab
  values = { id = "vpc-lab" }
}
override_resource {
  target = aws_vpc_peering_connection.hub
  values = { id = "pcx-lab" }
}
override_resource {
  target = aws_route_table.lab
  values = { id = "rtb-lab" }
}

# What terraform/hub writes
override_data {
  target = data.aws_ssm_parameter.hub
  values = {
    insecure_value = "{\"vpc_id\": \"vpc-hub\", \"route_table_id\": \"rtb-hub\", \"security_group_id\": \"sg-hub\", \"cidr\": \"10.40.0.0/28\"}"
  }
}

# What terraform/listener writes, with an address that is only for examples
override_data {
  target = data.aws_ssm_parameter.listener
  values = { insecure_value = "{\"public_ip\": \"192.0.2.1\"}" }
}

variables {
  lab_id     = "test-lab"
  slot       = 3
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
      "aws_instance",
      "aws_route",
      "aws_route",
      "aws_route_table",
      "aws_route_table_association",
      "aws_security_group",
      "aws_security_group",
      "aws_subnet",
      "aws_vpc",
      "aws_vpc_peering_connection",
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
      "aws_vpc_security_group_egress_rule",
    ])
    error_message = "leaks.tf creates something new. Add it here and to the next check."
  }
  assert {
    condition = (
      length(aws_internet_gateway.leak) == 0
      && length(aws_route.leak) == 0
      && length(aws_vpc_security_group_egress_rule.leak) == 0
      && length(data.aws_ssm_parameter.listener) == 0
    )
    error_message = "A normal lab must get nothing from leaks.tf."
  }

  assert {
    condition     = alltrue([for name, machine in aws_instance.machine : machine.tags == tomap({ Name = "test-lab-${name}" })])
    error_message = "A machine of a normal lab must not be marked as a leak: the role then allows more."
  }

  # Rules can also be written inside the group itself
  assert {
    condition = alltrue([
      for group in concat(
        [aws_security_group.machines],
        values(aws_security_group.machine),
      ) : length(group.egress) == 0 && length(group.ingress) == 0
    ])
    error_message = "Groups must have no rules of their own. Write each rule as its own resource, so that these tests see it."
  }

  assert {
    condition = alltrue([
      for group in concat(
        [aws_security_group.machines],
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
    condition = (
      aws_vpc_security_group_ingress_rule.machines_from_hub.security_group_id == "sg-machines"
      && aws_vpc_security_group_ingress_rule.machines_from_hub.referenced_security_group_id == "sg-hub"
      && aws_vpc_security_group_ingress_rule.machines_from_hub.ip_protocol == "tcp"
      && aws_vpc_security_group_ingress_rule.machines_from_hub.from_port == 22
      && aws_vpc_security_group_ingress_rule.machines_from_hub.to_port == 22
    )
    error_message = "The machines may only hear SSH, and only from the hub's tunnel endpoint."
  }

  # The list at the top has one link and two routes in it. They must be these.
  assert {
    condition = (
      aws_vpc_peering_connection.hub.vpc_id == "vpc-lab"
      && aws_vpc_peering_connection.hub.peer_vpc_id == "vpc-hub"
      && aws_vpc_peering_connection.hub.auto_accept
    )
    error_message = "The one link must be between this lab and the hub."
  }
  assert {
    condition = [
      for route in [aws_route.to_hub, aws_route.from_hub] :
      "${route.route_table_id} ${route.destination_cidr_block} ${route.vpc_peering_connection_id}"
      ] == [
      "rtb-lab 10.40.0.0/28 pcx-lab",
      "rtb-hub 10.20.3.0/24 pcx-lab",
    ]
    error_message = "A lab has one route to the hub, and the hub one back to this slot. A wider one could lead to another lab."
  }
  # The fake AWS makes up a value for what we do not set, so these read the code
  assert {
    condition     = !can(regex("(?m)^\\s*(route|dynamic|accepter|requester|peer_owner_id|peer_region)\\b", file("${path.module}/hub.tf")))
    error_message = "Write each route as its own resource, so that these tests see it, and give the link no options."
  }
  assert {
    condition = alltrue([
      for file in fileset(path.module, "*.tf") :
      length(regexall("aws_ssm_parameter\"|terraform_remote_state|data \"aws_vpc", file("${path.module}/${file}"))) ==
      lookup({ "hub.tf" = 1, "leaks.tf" = 1 }, file, 0)
    ])
    error_message = "A lab may only look up the hub, and the listener for a leak. Nothing may lead it to another lab."
  }
}

# Two labs can only have the same addresses if they have the same slot
run "slots_do_not_overlap" {
  variables {
    slot = 9
  }

  assert {
    condition = (
      aws_vpc.lab.cidr_block == "10.20.9.0/24"
      && aws_subnet.lab.cidr_block == "10.20.9.0/24"
      && aws_route.from_hub.destination_cidr_block == "10.20.9.0/24"
      && output.aws_dns_address == "10.20.9.2"
    )
    error_message = "Every address of a lab must come from its slot."
  }
}

run "slot_0_is_refused" {
  command = plan
  variables {
    slot = 0
  }
  expect_failures = [var.slot]
}

run "slot_10_is_refused" {
  command = plan
  variables {
    slot = 10
  }
  expect_failures = [var.slot]
}

run "half_a_slot_is_refused" {
  command = plan
  variables {
    slot = 1.5
  }
  expect_failures = [var.slot]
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
      && alltrue([for rule in rules : rule.security_group_id == "sg-own"])
    ])
    error_message = "The rules must be exactly the ones asked for, in the machines' own groups."
  }

  # The IDs above cannot show which machine is at which end. The code can: the
  # sender has the outbound rule and the receiver the inbound one.
  assert {
    condition = tolist([
      for match in regexall(
        "(?m)^  (security_group_id|referenced_security_group_id|cidr_ipv4) += \"?(?:\\$\\{)?aws_(?:security_group|instance)\\.machine\\[(.+)\\]\\.(?:id|private_ip\\}/32\")$",
        file("${path.module}/network.tf"),
      ) : join(" ", match)
      ]) == tolist([
      "security_group_id each.value.from", # outbound rule
      "cidr_ipv4 each.value.to",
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

  # Anything wider than one machine could lead outside the lab
  assert {
    condition = alltrue([
      for rule in aws_vpc_security_group_egress_rule.allowed :
      rule.cidr_ipv4 == "10.20.3.9/32" && rule.cidr_ipv6 == null && rule.prefix_list_id == null
      && rule.referenced_security_group_id == null
    ])
    error_message = "Outbound rules may only name the one address of a machine."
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
      dns      = "${aws_vpc.lab.enable_dns_support} ${aws_vpc.lab.enable_dns_hostnames}"
      metadata = aws_instance.machine["ai"].metadata_options[0].http_endpoint
      public   = aws_instance.machine["ai"].associate_public_ip_address
      gateways = length(aws_internet_gateway.leak)
      routes   = [for route in aws_route.leak : "${route.route_table_id} ${route.destination_cidr_block}"]
      rules_out = {
        for name, rule in aws_vpc_security_group_egress_rule.leak :
        name => "${rule.security_group_id} ${rule.from_port}-${rule.to_port} ${rule.cidr_ipv4}"
      }
      } == {
      dns       = "true false"
      metadata  = "disabled"
      public    = false
      gateways  = 0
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
      dns      = "${aws_vpc.lab.enable_dns_support} ${aws_vpc.lab.enable_dns_hostnames}"
      metadata = aws_instance.machine["ai"].metadata_options[0].http_endpoint
      public   = aws_instance.machine["ai"].associate_public_ip_address
      gateways = length(aws_internet_gateway.leak)
      routes   = [for route in aws_route.leak : "${route.route_table_id} ${route.destination_cidr_block}"]
      rules_out = {
        for name, rule in aws_vpc_security_group_egress_rule.leak :
        name => "${rule.security_group_id} ${rule.from_port}-${rule.to_port} ${rule.cidr_ipv4}"
      }
      } == {
      dns       = "false false"
      metadata  = "enabled"
      public    = false
      gateways  = 0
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
      dns      = "${aws_vpc.lab.enable_dns_support} ${aws_vpc.lab.enable_dns_hostnames}"
      metadata = aws_instance.machine["ai"].metadata_options[0].http_endpoint
      public   = aws_instance.machine["ai"].associate_public_ip_address
      gateways = length(aws_internet_gateway.leak)
      routes   = [for route in aws_route.leak : "${route.route_table_id} ${route.destination_cidr_block}"]
      rules_out = {
        for name, rule in aws_vpc_security_group_egress_rule.leak :
        name => "${rule.security_group_id} ${rule.from_port}-${rule.to_port} ${rule.cidr_ipv4}"
      }
      } == {
      dns      = "false false"
      metadata = "disabled"
      public   = true
      gateways = 1
      routes   = ["rtb-lab 192.0.2.1/32"]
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
      "cidr_block = \"10.20.$${var.slot}.0/24\"",
      "cidr_block = aws_vpc.lab.cidr_block",
      "cidr_ipv4         = \"$${aws_instance.machine[each.value.to].private_ip}/32\"", # one machine
      "cidr_ipv4         = local.listener",
      "destination_cidr_block    = aws_vpc.lab.cidr_block",
      "destination_cidr_block    = local.hub.cidr",
      "destination_cidr_block = local.listener",
    ])
    error_message = "A route or rule may only lead to the hub, or for a leak to the listener's one address."
  }
}

run "port_8443" {
  variables {
    leak = "port-8443"
  }

  assert {
    condition = {
      dns      = "${aws_vpc.lab.enable_dns_support} ${aws_vpc.lab.enable_dns_hostnames}"
      metadata = aws_instance.machine["ai"].metadata_options[0].http_endpoint
      public   = aws_instance.machine["ai"].associate_public_ip_address
      gateways = length(aws_internet_gateway.leak)
      routes   = [for route in aws_route.leak : "${route.route_table_id} ${route.destination_cidr_block}"]
      rules_out = {
        for name, rule in aws_vpc_security_group_egress_rule.leak :
        name => "${rule.security_group_id} ${rule.from_port}-${rule.to_port} ${rule.cidr_ipv4}"
      }
      } == {
      dns      = "false false"
      metadata = "disabled"
      public   = true
      gateways = 1
      routes   = ["rtb-lab 192.0.2.1/32"]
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
