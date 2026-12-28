locals {
  github_host = "token.actions.githubusercontent.com"

  owner_with_mfa = {
    Sid       = "OwnerWithRecentMfa"
    Effect    = "Allow"
    Principal = { AWS = aws_iam_user.owner.arn }
    Action    = "sts:AssumeRole"
    Condition = local.recent_mfa
  }
}

# --- range-read: look around, change nothing. The only role without MFA.

resource "aws_iam_role" "read" {
  name                 = "range-read"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "Owner"
      Effect    = "Allow"
      Principal = { AWS = aws_iam_user.owner.arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "read" {
  role       = aws_iam_role.read.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

# ReadOnlyAccess also reads contents. Without this, a session with no MFA
# could fetch the SSH CA key and log in to lab machines.
resource "aws_iam_role_policy" "read_no_secrets" {
  name = "no-secrets"
  role = aws_iam_role.read.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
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
    ]
  })
}

# --- range-admin: applies bootstrap, control and listener. Owner only.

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
    Version = "2012-10-17"
    Statement = concat([local.owner_with_mfa], [
      # Empty until the repository exists and github_subject is set
      for provider in aws_iam_openid_connect_provider.github : {
        Sid       = "GithubMainBranch"
        Effect    = "Allow"
        Principal = { Federated = provider.arn }
        Action    = "sts:AssumeRoleWithWebIdentity"
        # StringEquals, not StringLike: exactly one repository and branch
        Condition = {
          StringEquals = {
            "${local.github_host}:aud" = "sts.amazonaws.com"
            "${local.github_host}:sub" = var.github_subject
          }
        }
      }
    ])
  })
}

# Lets AWS check tokens that GitHub signs, so GitHub stores no AWS keys
resource "aws_iam_openid_connect_provider" "github" {
  count = var.github_subject == null ? 0 : 1

  url            = "https://${local.github_host}"
  client_id_list = ["sts.amazonaws.com"]
}

# AWS uses this role to connect Instance Connect Endpoints to a network. AWS
# normally creates it with the first endpoint, but the operator may not touch IAM.
resource "aws_iam_service_linked_role" "instance_connect" {
  aws_service_name = "ec2-instance-connect.amazonaws.com"
}
