locals {
  github_host = "token.actions.githubusercontent.com"

  owner_with_mfa = {
    Sid       = "OwnerWithRecentMfa"
    Effect    = "Allow"
    Principal = { AWS = aws_iam_user.owner.arn }
    Action    = "sts:AssumeRole"
    Condition = local.recent_mfa
  }

  # Empty until the repository exists and github_subject is set
  github_main_branch = [
    for arn in local.github_provider_arns : {
      Sid       = "GithubMainBranch"
      Effect    = "Allow"
      Principal = { Federated = arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      # StringEquals, not StringLike: exactly one repository and branch
      Condition = {
        StringEquals = {
          "${local.github_host}:aud" = "sts.amazonaws.com"
          "${local.github_host}:sub" = var.github_subject
        }
      }
    }
  ]

  # Startup scripts often hold passwords, and "Describe" calls can read those of
  # the older machines in this account. Matches when the project tag is missing.
  deny_other_user_data = [
    {
      Sid       = "DenyOtherStartupScripts"
      Effect    = "Deny"
      Action    = "ec2:DescribeInstanceAttribute"
      Resource  = "*"
      Condition = { StringNotEquals = { "aws:ResourceTag/project" = "no-way-out" } }
    },
    {
      # Also holds startup scripts, but has no tag limit. We use no launch templates.
      Sid      = "DenyLaunchTemplates"
      Effect   = "Deny"
      Action   = "ec2:DescribeLaunchTemplateVersions"
      Resource = "*"
    },
  ]

  # An account can hold only one GitHub provider, so there may be an older one
  github_provider_arns = (
    var.github_subject == null ? [] :
    var.create_github_provider ? aws_iam_openid_connect_provider.github[*].arn :
    ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:oidc-provider/${local.github_host}"]
  )
}

# --- range-read: look at this project, change nothing. The only role without MFA.

resource "aws_iam_role" "read" {
  name                 = "range-read"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    # GitHub needs this role for 'range audit', which reads the baseline. The operator
    # may not: whoever can leave something behind must not decide what is normal.
    Statement = concat([{
      Sid       = "Owner"
      Effect    = "Allow"
      Principal = { AWS = aws_iam_user.owner.arn }
      Action    = "sts:AssumeRole"
    }], local.github_main_branch)
  })
}

# Not AWS's ReadOnlyAccess: the account also holds older, unrelated buckets,
# Lambdas and logs, and that policy reads their contents. Later layers add what
# they need here.
resource "aws_iam_role_policy" "read" {
  name = "see-project"
  role = aws_iam_role.read.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Cannot be limited to our own machines and networks. Shows settings only.
        Sid      = "SeeEc2"
        Effect   = "Allow"
        Action   = "ec2:Describe*"
        Resource = "*"
      },
      {
        Sid    = "SeeBuckets"
        Effect = "Allow"
        Action = [
          "s3:GetBucket*",
          "s3:GetEncryptionConfiguration",
          "s3:GetLifecycleConfiguration",
          "s3:ListBucket",
          "s3:ListBucketVersions",
        ]
        Resource = [for bucket in aws_s3_bucket.this : bucket.arn]
      },
      {
        Sid      = "ReadDataFiles"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:GetObjectVersion"]
        Resource = "${aws_s3_bucket.this["data"].arn}/*"
      },
      {
        Sid    = "SeeOwnerAndRoles"
        Effect = "Allow"
        Action = ["iam:Get*", "iam:List*"]
        Resource = [
          aws_iam_user.owner.arn,
          aws_iam_role.read.arn,
          aws_iam_role.operator.arn,
          aws_iam_role.admin.arn,
        ]
      },
      {
        Sid      = "SeeBudget"
        Effect   = "Allow"
        Action   = "budgets:ViewBudget"
        Resource = aws_budgets_budget.monthly.arn
      },
    ]
  })
}

# A Deny wins over any Allow added later by mistake. Without this, a session
# with no MFA could fetch the SSH CA key and log in to lab machines.
resource "aws_iam_role_policy" "read_no_secrets" {
  name = "no-secrets"
  role = aws_iam_role.read.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(local.deny_other_user_data, [
      {
        Sid      = "NoParameterValues"
        Effect   = "Deny"
        Action   = "ssm:GetParameter*"
        Resource = "*"
      },
      {
        Sid      = "NoStateContents"
        Effect   = "Deny"
        Action   = "s3:GetObject*"
        Resource = "${aws_s3_bucket.this["state"].arn}/*"
      },
    ])
  })
}

# --- range-admin: applies bootstrap, control, listener and hub. Owner only.

resource "aws_iam_role" "admin" {
  name                 = "range-admin"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [local.owner_with_mfa]
  })
}

resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# --- range-operator: builds labs and images. Its limits are in operator_policy.tf.

resource "aws_iam_role" "operator" {
  name                 = "range-operator"
  max_session_duration = 7200

  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = concat([local.owner_with_mfa], local.github_main_branch)
  })
}

# Lets AWS check tokens that GitHub signs, so GitHub stores no AWS keys
resource "aws_iam_openid_connect_provider" "github" {
  count = var.github_subject != null && var.create_github_provider ? 1 : 0

  url            = "https://${local.github_host}"
  client_id_list = ["sts.amazonaws.com"]
}

# AWS uses this role to connect Instance Connect Endpoints to a network, for the hub and
# the listener. AWS also creates it with the first endpoint, but then it is in no state file.
resource "aws_iam_service_linked_role" "instance_connect" {
  count = var.create_instance_connect_role ? 1 : 0

  aws_service_name = "ec2-instance-connect.amazonaws.com"
}
