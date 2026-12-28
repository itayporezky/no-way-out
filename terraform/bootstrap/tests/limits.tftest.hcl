# Checks the promises that matter most, with a fake AWS. No account is needed:
#   tofu init -backend=false && tofu test

mock_provider "aws" {}

variables {
  budget_email = "nobody@example.com"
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
      || s.Condition.StringEquals["ec2:MetadataHttpEndpoint"] == "disabled")
      if strcontains(jsonencode(s.Action), "ec2:RunInstances") && strcontains(jsonencode(s.Resource), ":instance/")
    ])
    error_message = "A launch rule is missing a size, role, tag or metadata limit."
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

  assert {
    condition = [
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement :
      s.Condition.NumericEquals["ec2-instance-connect:remotePort"]
      if strcontains(jsonencode(s.Action), "ec2-instance-connect:")
    ] == ["22"]
    error_message = "Tunnels must reach port 22 only."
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

  # IAM's limit for the inline policies of one role
  assert {
    condition     = length(aws_iam_role_policy.operator.policy) < 10240
    error_message = "The operator policy is too long for IAM."
  }
}

run "with_a_repository" {
  variables {
    github_subject = "repo:example@1/no-way-out@2:ref:refs/heads/main"
  }

  assert {
    condition = [
      for s in jsondecode(aws_iam_role.operator.assume_role_policy).Statement :
      s.Condition.StringEquals if s.Action == "sts:AssumeRoleWithWebIdentity"
      ] == [{
        "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
        "token.actions.githubusercontent.com:sub" = "repo:example@1/no-way-out@2:ref:refs/heads/main"
    }]
    error_message = "GitHub must match one exact subject and audience."
  }
}

run "other_branches_are_rejected" {
  command = plan

  variables {
    github_subject = "repo:example@1/no-way-out@2:ref:refs/heads/*"
  }

  expect_failures = [var.github_subject]
}
