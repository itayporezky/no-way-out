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
      if s.Effect == "Allow" && strcontains(jsonencode(s.Resource), ":instance/")
    ])
    error_message = "A launch rule is missing a size, role, tag or metadata limit."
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
