# The person who runs the project. No access keys. The root user sets the
# password and the first MFA device by hand, so neither is ever in state.
resource "aws_iam_user" "owner" {
  name = "owner"

  # Lets the final destroy remove the password and MFA device made by hand
  force_destroy = true
}

locals {
  # The MFA code was entered in the last 15 minutes. Passing a code to
  # AssumeRole counts as entering it now. A stolen CLI session is not enough.
  recent_mfa = {
    Bool            = { "aws:MultiFactorAuthPresent" = "true" }
    NumericLessThan = { "aws:MultiFactorAuthAge" = "900" }
  }
}

resource "aws_iam_user_policy" "owner" {
  name = "own-login-and-roles"
  user = aws_iam_user.owner.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AssumeProjectRoles"
        Effect = "Allow"
        Action = "sts:AssumeRole"
        Resource = [
          aws_iam_role.read.arn,
          aws_iam_role.operator.arn,
          aws_iam_role.admin.arn,
        ]
      },
      {
        # What 'aws login' needs: the SignInLocalDevelopmentAccess managed policy,
        # minus 'aws login --remote', whose code can be phished from another machine
        Sid      = "AwsLoginOnThisMachine"
        Effect   = "Allow"
        Action   = ["signin:AuthorizeOAuth2Access", "signin:CreateOAuth2Token"]
        Resource = "arn:aws:signin:*:${data.aws_caller_identity.current.account_id}:oauth2/public-client/localhost"
      },
      {
        Sid      = "OwnPassword"
        Effect   = "Allow"
        Action   = ["iam:GetUser", "iam:ChangePassword", "iam:ListMFADevices", "iam:GetMFADevice"]
        Resource = aws_iam_user.owner.arn
      },
      {
        # The console's Security credentials page needs these. They have no narrower resource.
        Sid      = "ViewLoginSettings"
        Effect   = "Allow"
        Action   = ["iam:GetAccountPasswordPolicy", "iam:ListVirtualMFADevices"]
        Resource = "*"
      },
      {
        # Needs MFA already. Otherwise a stolen session could add its own
        # device and use that device's codes to reach range-admin.
        Sid    = "OwnMfaDevices"
        Effect = "Allow"
        Action = [
          "iam:CreateVirtualMFADevice",
          "iam:DeleteVirtualMFADevice",
          "iam:EnableMFADevice",
          "iam:DeactivateMFADevice",
          "iam:ResyncMFADevice",
        ]
        Resource = [
          aws_iam_user.owner.arn,
          "arn:aws:iam::${data.aws_caller_identity.current.account_id}:mfa/${var.mfa_device_name}",
        ]
        Condition = local.recent_mfa
      },
    ]
  })
}
