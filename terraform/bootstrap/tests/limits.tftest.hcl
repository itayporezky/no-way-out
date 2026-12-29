# Checks the promises that matter most, with a fake AWS. No account is needed:
#   tofu init -backend=false && tofu test

mock_provider "aws" {
  # As long as the real names, because one test measures the policy
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::no-way-out-state-12345678" }
  }
  # An attachment only accepts something that looks like an ARN
  mock_resource "aws_iam_policy" {
    defaults = { arn = "arn:aws:iam::123456789012:policy/fake" }
  }
}

# Every variable is set here, because 'tofu test' also reads local.auto.tfvars
variables {
  budget_email                 = "nobody@example.com"
  mfa_device_name              = "owner"
  github_subject               = null
  create_github_provider       = true
  create_instance_connect_role = true
  empty_buckets_on_destroy     = false
}

run "without_a_repository" {
  assert {
    condition     = length(aws_iam_openid_connect_provider.github) == 0
    error_message = "GitHub must have no access until github_subject is set."
  }

  assert {
    condition = alltrue([
      for role in [aws_iam_role.operator, aws_iam_role.admin] : alltrue([
        for s in jsondecode(role.assume_role_policy).Statement :
        s.Condition.Bool["aws:MultiFactorAuthPresent"] == "true"
        && s.Condition.NumericLessThan["aws:MultiFactorAuthAge"] == "900"
      ])
    ])
    error_message = "Operator and admin must need a recent MFA code."
  }

  # Every statement that can start a machine must limit its size and refuse a role
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      toset(s.Condition.StringEquals["ec2:InstanceType"]) == toset(["t2.micro", "t3.small"])
      && s.Condition.Null["ec2:InstanceProfile"] == "true"
      && s.Condition.StringEquals["aws:RequestTag/project"] == "no-way-out"
      && (s.Condition.StringEquals["aws:RequestTag/layer"] == "image"
        || try(s.Condition.StringEquals["ec2:MetadataHttpEndpoint"], "") == "disabled"
      || s.Sid == "LaunchMetadataLeak")
      if strcontains(jsonencode(s.Action), "ec2:RunInstances") && strcontains(jsonencode(s.Resource), ":instance/")
    ])
    error_message = "A launch rule is missing a size, role, tag or metadata limit."
  }

  # The leak tag is what keeps this exception away from normal labs
  assert {
    condition = [
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      [s.Condition.StringEquals["aws:RequestTag/layer"], s.Condition.StringEquals["aws:RequestTag/leak"], s.Condition.StringEquals["ec2:MetadataHttpTokens"]]
      if s.Sid == "LaunchMetadataLeak"
    ] == [["lab", "metadata-on", "required"]]
    error_message = "A lab machine may only have the metadata service on if its launch carries the tag leak=metadata-on, and only IMDSv2."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      !can(regex("ModifyInstanceMetadata|DeleteTags", jsonencode(s.Action))) if s.Effect == "Allow"
    ])
    error_message = "The operator must not be able to switch metadata on later, or to remove the leak tag."
  }

  assert {
    condition = [
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      [s.Condition.StringEquals["ec2:VolumeType"], s.Condition.NumericLessThanEquals["ec2:VolumeSize"]]
      if strcontains(jsonencode(s.Resource), ":volume/")
    ] == [["gp3", "30"]]
    error_message = "Disks must be gp3 and at most 30 GB."
  }

  assert {
    condition = [
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      s.Condition.NumericLessThanEqualsIfExists if strcontains(jsonencode(s.Resource), ":volume/")
    ] == [{ "ec2:VolumeIops" = "3000", "ec2:VolumeThroughput" = "125" }]
    error_message = "Disks must not be faster than what gp3 includes for free."
  }

  assert {
    condition = [
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement : s.Condition.StringEquals
      if s.Sid == "ChangeOrDeleteTagged"
      ] == [{
        "aws:ResourceTag/project" = "no-way-out"
        "aws:ResourceTag/layer"   = ["lab", "image"]
    }]
    error_message = "The operator may only change or delete tagged lab and image resources."
  }

  # Changing any other attribute could give a machine a bigger size
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      s.Condition.StringEquals["ec2:Attribute/InstanceInitiatedShutdownBehavior"] == "terminate"
      if strcontains(jsonencode(s.Action), "ec2:ModifyInstanceAttribute")
    ])
    error_message = "The only machine attribute the operator may change is terminate on shutdown."
  }

  # All labs share one tunnel endpoint. terraform/hub and terraform/listener each give the
  # right to use their own one, by its ID.
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      !can(regex("InstanceConnect|instance-connect|CreateNetworkInterface", jsonencode(s.Action))) if s.Effect == "Allow"
    ])
    error_message = "The operator must not make, delete or open a tunnel endpoint with the rights of this layer."
  }

  # Here a link could only be allowed to any network of ours, not just to the hub
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      !strcontains(jsonencode(s.Action), "Peering") if s.Effect == "Allow"
    ])
    error_message = "The right to link networks belongs in terraform/hub, which can name the hub."
  }
  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      contains(s.Condition.StringEquals["ec2:CreateAction"], "CreateVpcPeeringConnection") if s.Sid == "TagOnlyWhileCreating"
    ])
    error_message = "The link to the hub is created with tags, and AWS refuses it without this."
  }

  assert {
    condition = alltrue(flatten([
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement : [
        for path in s.Resource : endswith(path, "/lab/*") || endswith(path, "/image/*")
      ] if strcontains(jsonencode(s.Action), "Object")
    ]))
    error_message = "The operator may only open files under lab/ and image/."
  }

  assert {
    condition = [
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      [s.Effect, s.Action, s.Condition] if s.Sid == "DenyOtherRegions"
    ] == [["Deny", "*", { StringNotEquals = { "aws:RequestedRegion" = "us-east-1" } }]]
    error_message = "Every region except us-east-1 must be denied."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      contains(s.Action, "iam:*") && contains(s.Action, "sts:AssumeRole*")
      if s.Sid == "DenyAccountAndIdentity" && s.Effect == "Deny"
    ])
    error_message = "IAM changes and other roles must be denied."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      can(s.Condition.StringEquals["ec2:CreateAction"])
      if s.Effect == "Allow" && strcontains(jsonencode(s.Action), "ec2:CreateTags")
    ])
    error_message = "The operator must not be able to tag things that already exist."
  }

  # Action = "*" with a tag condition is still too wide, so no Allow may use it
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      !can(regex("\"(\\*|ec2:\\*|iam:|sts:)", jsonencode(s.Action)))
      if s.Effect == "Allow"
    ])
    error_message = "The operator must get no IAM, role or catch-all permission."
  }

  # The account holds older images and network interfaces that are not ours
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      try(s.Condition.Bool["ec2:Public"], "") == "true"
      || try(s.Condition.StringEquals["aws:ResourceTag/project"], "") == "no-way-out"
      if s.Effect == "Allow" && strcontains(jsonencode(s.Resource), "::image/")
    ])
    error_message = "The operator may only launch public images and our own."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      s.Effect == "Deny" && s.Action == "ec2:RunInstances" && endswith(s.Resource, ":network-interface/eni-*")
      if s.Sid == "DenyExistingInterfaces"
    ])
    error_message = "The operator must not launch with an existing network interface."
  }

  assert {
    condition = alltrue([
      for policy in [aws_iam_role_policy.operator.policy, aws_iam_role_policy.read_no_secrets.policy] : anytrue([
        for s in jsondecode(policy).Statement :
        s.Effect == "Deny" && s.Condition.StringNotEquals["aws:ResourceTag/project"] == "no-way-out"
        if s.Action == "ec2:DescribeInstanceAttribute"
      ])
    ])
    error_message = "Startup scripts of machines that are not ours must stay unreadable."
  }

  assert {
    condition = [
      for s in jsondecode(aws_iam_role_policy.read.policy).Statement : s.Sid if s.Resource == "*"
    ] == ["SeeEc2"]
    error_message = "Except for EC2 settings, range-read may only see this project."
  }

  # IAM allows 10240 characters for all inline policies of a role together, and
  # terraform/control (400) and terraform/listener (600) add theirs. That of terraform/hub is
  # a managed policy, which does not count here.
  assert {
    condition     = length(aws_iam_role_policy.operator.policy) <= 8140
    error_message = "The operator policy is too long for IAM: ${length(aws_iam_role_policy.operator.policy)} characters."
  }
}

# The rights for AWS's network analyzer are in a policy of their own
run "analyzer" {
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_policy.analyzer.policy).Statement : (
        try(s.Condition.StringEquals["aws:RequestTag/project"], s.Condition.StringEquals["aws:ResourceTag/project"]) == "no-way-out"
        && try(s.Condition.StringEquals["aws:RequestTag/layer"], s.Condition.StringEquals["aws:ResourceTag/layer"]) == "lab"
      ) if s.Resource != "*"
    ])
    error_message = "The analyzer may only make, use and delete things with the tags of a lab."
  }

  # Whatever has no tag condition may only read
  assert {
    condition = alltrue(flatten([
      for s in jsondecode(aws_iam_policy.analyzer.policy).Statement : [
        for action in s.Action : can(regex(":(Get|Describe|List|Search)", action)) || action == "tiros:CreateQuery"
      ] if s.Resource == "*"
    ]))
    error_message = "Without a tag condition, the analyzer may only read settings."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_policy.analyzer.policy).Statement :
      can(s.Condition.StringEquals["ec2:CreateAction"]) if strcontains(jsonencode(s.Action), "ec2:CreateTags")
    ])
    error_message = "The operator must not be able to tag things that already exist."
  }

  # IAM allows 6144 characters for a managed policy
  assert {
    condition     = length(aws_iam_policy.analyzer.policy) <= 6144
    error_message = "The analyzer policy is too long for IAM."
  }
}

run "with_a_repository" {
  variables {
    github_subject = "repo:example@1/no-way-out@2:ref:refs/heads/main"
  }

  assert {
    condition = alltrue([
      for role in [aws_iam_role.operator, aws_iam_role.read] : [
        for s in jsondecode(role.assume_role_policy).Statement :
        s.Condition.StringEquals if s.Action == "sts:AssumeRoleWithWebIdentity"
        ] == [{
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:example@1/no-way-out@2:ref:refs/heads/main"
      }]
    ])
    error_message = "GitHub must match one exact subject and audience."
  }

  assert {
    condition     = !strcontains(aws_iam_role.admin.assume_role_policy, "AssumeRoleWithWebIdentity")
    error_message = "GitHub must never become range-admin."
  }
}

# What an older project made is used as it is, never managed or deleted
run "with_an_older_github_provider_and_role" {
  variables {
    github_subject               = "repo:example@1/no-way-out@2:ref:refs/heads/main"
    create_github_provider       = false
    create_instance_connect_role = false
  }

  assert {
    condition = (length(aws_iam_openid_connect_provider.github) == 0
    && length(aws_iam_service_linked_role.instance_connect) == 0)
    error_message = "Things that already exist in the account must not be managed here."
  }

  assert {
    condition = [
      for s in jsondecode(aws_iam_role.operator.assume_role_policy).Statement :
      endswith(s.Principal.Federated, ":oidc-provider/token.actions.githubusercontent.com")
      if s.Action == "sts:AssumeRoleWithWebIdentity"
    ] == [true]
    error_message = "GitHub must be able to log in through the older provider."
  }
}

run "other_branches_are_rejected" {
  command = plan

  variables {
    github_subject = "repo:example@1/no-way-out@2:ref:refs/heads/*"
  }

  expect_failures = [var.github_subject]
}
