# Checks the promises that matter most, with a fake AWS. No account is needed. This reads
# our code: only a token that really arrives shows that the listener hears anything.

mock_provider "aws" {
  mock_resource "aws_instance" {
    defaults = {
      id         = "i-listener"
      arn        = "arn:aws:ec2:us-east-1:123456789012:instance/i-listener"
      private_ip = "10.30.0.5"
    }
  }
  mock_resource "aws_eip" {
    defaults = { public_ip = "192.0.2.1" }
  }
  mock_resource "aws_ec2_instance_connect_endpoint" {
    defaults = {
      id  = "eice-listener"
      arn = "arn:aws:ec2:us-east-1:123456789012:instance-connect-endpoint/eice-listener"
    }
  }
  mock_resource "aws_ssm_parameter" {
    defaults = { arn = "arn:aws:ssm:us-east-1:123456789012:parameter/no-way-out/listener" }
  }
}

# The fake AWS gives every group and subnet the same ID, which would hide a mix-up
override_resource {
  target = aws_security_group.listener
  values = { id = "sg-listener" }
}
override_resource {
  target = aws_security_group.endpoint
  values = { id = "sg-endpoint" }
}
override_resource {
  target = aws_subnet.public
  values = { id = "subnet-public" }
}
override_resource {
  target = aws_subnet.endpoint
  values = { id = "subnet-endpoint" }
}

variables {
  zone = "leak.example.com"
}

run "firewall" {
  # A test only sees the resources it names. This reads the code and lists everything
  # that it may create.
  assert {
    condition = sort(flatten([
      for file in fileset(path.module, "*.tf") :
      regexall("(?m)^(?:resource|module) \"(\\w+)\"", file("${path.module}/${file}"))
      ])) == tolist([
      "aws_ec2_instance_connect_endpoint",
      "aws_eip",
      "aws_iam_role_policy",
      "aws_instance",
      "aws_internet_gateway",
      "aws_route",
      "aws_route_table",
      "aws_route_table_association",
      "aws_security_group",
      "aws_security_group",
      "aws_ssm_parameter",
      "aws_subnet",
      "aws_subnet",
      "aws_vpc",
      "aws_vpc_security_group_egress_rule",
      "aws_vpc_security_group_ingress_rule",
    ])
    error_message = "This layer creates something new. Check what it opens, then add it to this list."
  }

  assert {
    condition = {
      for name, rule in aws_vpc_security_group_ingress_rule.internet :
      name => [rule.security_group_id, rule.cidr_ipv4, rule.ip_protocol, rule.from_port, rule.to_port]
      } == {
      tcp  = ["sg-listener", "0.0.0.0/0", "tcp", 0, 65535]
      udp  = ["sg-listener", "0.0.0.0/0", "udp", 0, 65535]
      icmp = ["sg-listener", "0.0.0.0/0", "icmp", -1, -1]
    }
    error_message = "The listener must hear every TCP and UDP port, and ping, from everywhere."
  }

  # The list above has one outbound rule in it. It must be the endpoint's.
  assert {
    condition = (
      aws_vpc_security_group_egress_rule.endpoint_to_listener.security_group_id == "sg-endpoint"
      && aws_vpc_security_group_egress_rule.endpoint_to_listener.referenced_security_group_id == "sg-listener"
      && aws_vpc_security_group_egress_rule.endpoint_to_listener.ip_protocol == "tcp"
      && aws_vpc_security_group_egress_rule.endpoint_to_listener.from_port == 22
      && aws_vpc_security_group_egress_rule.endpoint_to_listener.to_port == 22
    )
    error_message = "The only outbound rule must be SSH from the endpoint to the listener."
  }

  # Rules can also be written inside the group itself
  assert {
    condition = alltrue([
      for group in [aws_security_group.listener, aws_security_group.endpoint] :
      length(group.egress) == 0 && length(group.ingress) == 0
    ])
    error_message = "Groups must have no rules of their own. Write each rule as its own resource, so that these tests see it."
  }

  assert {
    condition     = !aws_vpc.listener.enable_dns_support && aws_vpc.listener.assign_generated_ipv6_cidr_block != true
    error_message = "AWS DNS must be off, because no firewall rule covers it. IPv6 would need rules of its own."
  }
}

run "machine" {
  assert {
    condition = (
      aws_instance.listener.metadata_options[0].http_endpoint == "disabled"
      && aws_instance.listener.vpc_security_group_ids == toset(["sg-listener"])
      && aws_instance.listener.subnet_id == "subnet-public"
    )
    error_message = "The listener needs metadata off, and only its own group and subnet."
  }

  # The fake AWS makes up a value for what we do not set, so this reads the code
  assert {
    condition     = !can(regex("iam_instance_profile|key_name|user_data", file("${path.module}/machine.tf")))
    error_message = "There must be no AWS role, key pair or startup script to steal."
  }

  assert {
    condition = (
      aws_instance.listener.instance_type == "t2.micro"
      && aws_instance.listener.root_block_device[0].encrypted
      && aws_instance.listener.root_block_device[0].volume_size <= 10
    )
    error_message = "The listener must be small and cheap, with an encrypted disk."
  }

  assert {
    condition     = aws_instance.listener.instance_initiated_shutdown_behavior == "stop"
    error_message = "The machine switches itself off. With 'terminate' it would then be gone."
  }
}

run "way_in" {
  assert {
    condition = (
      aws_ec2_instance_connect_endpoint.listener.preserve_client_ip == false
      && aws_ec2_instance_connect_endpoint.listener.subnet_id == "subnet-endpoint"
      && aws_ec2_instance_connect_endpoint.listener.security_group_ids == toset(["sg-endpoint"])
    )
    error_message = "The endpoint must use its own address, subnet and group."
  }

  # setup.sh lets only this range talk to SSH
  assert {
    condition     = strcontains(file("${path.module}/setup.sh"), "\nendpoint=${aws_subnet.endpoint.cidr_block} ")
    error_message = "setup.sh must let in the endpoint's address range, and no other."
  }

  assert {
    condition     = aws_route_table_association.public.subnet_id == "subnet-public"
    error_message = "Only the public subnet may have a route to the internet."
  }
}

run "address_book" {
  assert {
    condition = (
      aws_ssm_parameter.listener.name == "/no-way-out/listener"
      && aws_ssm_parameter.listener.type == "String"
      && jsondecode(aws_ssm_parameter.listener.insecure_value) == {
        instance_id = "i-listener"
        public_ip   = "192.0.2.1"
        private_ip  = "10.30.0.5"
        endpoint_id = "eice-listener"
        zone        = "leak.example.com"
      }
    )
    error_message = "'range' reads exactly this parameter with exactly these fields."
  }

  assert {
    condition     = output.dns_records == "leak.example.com.  NS  ns.leak.example.com.\nns.leak.example.com.  A  192.0.2.1\n"
    error_message = "The output must show the NS record and the address of its name server."
  }
}

run "operator" {
  assert {
    condition = [
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      [s.Effect, s.Action, s.Resource, try(s.Condition, null)]
      ] == [
      ["Allow", "ssm:GetParameter", "arn:aws:ssm:us-east-1:123456789012:parameter/no-way-out/listener", null],
      ["Allow", ["ec2:StartInstances", "ec2:StopInstances"], "arn:aws:ec2:us-east-1:123456789012:instance/i-listener", null],
      ["Allow", "ec2-instance-connect:OpenTunnel",
        "arn:aws:ec2:us-east-1:123456789012:instance-connect-endpoint/eice-listener",
      { NumericEquals = { "ec2-instance-connect:remotePort" = "22" } }],
    ]
    error_message = "The operator may read the parameter, switch the listener on and off and open its tunnel, and nothing else."
  }

  # All inline policies of a role share 10240 characters. Bootstrap may use 8140 of
  # them, terraform/control 400, terraform/hub 1100 and this layer 600.
  assert {
    condition     = length(aws_iam_role_policy.operator.policy) <= 600
    error_message = "This leaves too little room next to the other policies of range-operator."
  }
}

# The other layers, read as text. The hub is linked to the labs and to nothing else, and only
# the planted leaks in lab/leaks.tf may open a lab.
# The tests of terraform/lab make sure that a normal lab gets nothing from that file, and
# that a leak leads to the listener's one address.
run "nothing_else_touches_the_internet" {
  # What can carry traffic out of a network, or into another one
  assert {
    condition = flatten([
      for file in fileset("${path.module}/..", "{bootstrap,control,hub,lab}/*.tf") : [
        for kind in flatten(regexall("(?m)^resource \"aws_(\\w+)\"", file("${path.module}/../${file}"))) : "${file}: ${kind}"
        if can(regex("gateway|^eip|route|peering|transit|vpn|vpc_endpoint|network_interface|^lb|^alb|^elb", kind))
      ]
      ]) == [
      "hub/network.tf: route_table",
      "hub/network.tf: route_table_association",
      "lab/hub.tf: vpc_peering_connection",
      "lab/hub.tf: route_table",
      "lab/hub.tf: route_table_association",
      "lab/hub.tf: route",
      "lab/hub.tf: route",
      "lab/leaks.tf: internet_gateway",
      "lab/leaks.tf: route",
    ]
    error_message = "Apart from the link between a lab and the hub, only the listener's layer and the planted leaks may have a gateway, a route or a public address."
  }

  assert {
    condition = alltrue([
      for file in fileset("${path.module}/..", "{bootstrap,control,hub,lab}/*.tf") :
      !can(regex("0\\.0\\.0\\.0/0|::/0", file("${path.module}/../${file}")))
    ])
    error_message = "Only the listener's layer may have a rule for the whole internet."
  }

  # And a normal lab and the hub do not know the listener, so no rule or route can name it
  assert {
    condition = alltrue([
      for file in setsubtract(fileset("${path.module}/..", "{hub,lab}/*.tf"), ["lab/leaks.tf"]) :
      !can(regex("(?i)listener|10\\.30\\.|terraform_remote_state", file("${path.module}/../${file}")))
    ])
    error_message = "Outside leaks.tf, the lab and the hub must have nothing that points at the listener."
  }

  assert {
    condition     = strcontains(file("${path.module}/../lab/network.tf"), "cidr_block = \"10.20.$${var.slot}.0/24\"") && aws_vpc.listener.cidr_block == "10.30.0.0/24"
    error_message = "The two networks must have different address ranges, or the check above looks for the wrong one."
  }
}

run "zone_with_a_dot_at_the_end_is_refused" {
  command = plan
  variables {
    zone = "leak.example.com."
  }
  expect_failures = [var.zone]
}

# The whole domain would move to a server that knows none of its other names
run "whole_domain_is_refused" {
  command = plan
  variables {
    zone = "example.com"
  }
  expect_failures = [var.zone]
}
