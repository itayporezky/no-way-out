output "state_bucket" {
  description = "State bucket. The operator may use only the keys under lab/ and image/."
  value       = aws_s3_bucket.this["state"].id
}

output "data_bucket" {
  description = "Data bucket. The operator may use only the keys under lab/ and image/."
  value       = aws_s3_bucket.this["data"].id
}

output "operator_role_arn" {
  description = "The role GitHub Actions asks for."
  value       = aws_iam_role.operator.arn
}

# 'aws login' and OpenTofu cannot ask for an MFA code. So the CLI asks, in the
# *-mfa profiles, and the plain profiles pass its temporary keys on to any tool.
# One hour is the most AWS gives a role that is reached from an 'aws login' session.
output "aws_config" {
  description = "Profiles to add to ~/.aws/config."
  value       = <<-EOT
    [profile range-read]
    role_arn = ${aws_iam_role.read.arn}
    source_profile = no-way-out-owner
    region = us-east-1
    %{for name, role in { operator = aws_iam_role.operator, admin = aws_iam_role.admin } ~}

    [profile range-${name}-mfa]
    role_arn = ${role.arn}
    source_profile = no-way-out-owner
    mfa_serial = arn:aws:iam::${data.aws_caller_identity.current.account_id}:mfa/${var.mfa_device_name}
    duration_seconds = 3600
    region = us-east-1

    [profile range-${name}]
    credential_process = aws configure export-credentials --profile range-${name}-mfa --format process
    region = us-east-1
    %{endfor~}
  EOT
}
