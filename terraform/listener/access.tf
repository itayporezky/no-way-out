# Where 'range' and scripts/listener.sh look up the listener. If this is missing, a lab
# can only be inconclusive. Nothing in it is secret.
resource "aws_ssm_parameter" "listener" {
  name        = "/no-way-out/listener"
  description = "Where the listener is"
  type        = "String"

  insecure_value = jsonencode({
    instance_id = aws_instance.listener.id
    public_ip   = aws_eip.listener.public_ip
    private_ip  = aws_instance.listener.private_ip
    endpoint_id = aws_ec2_instance_connect_endpoint.listener.id
    zone        = var.zone
  })
}

# What the daily role may do here: these four calls on these three things. Bootstrap made
# the role. This layer only adds a policy, so removing the layer also removes the access.
resource "aws_iam_role_policy" "operator" {
  name = "use-listener"
  role = "range-operator"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "ssm:GetParameter"
        Resource = aws_ssm_parameter.listener.arn
      },
      {
        Effect   = "Allow"
        Action   = ["ec2:StartInstances", "ec2:StopInstances"]
        Resource = aws_instance.listener.arn
      },
      {
        Effect    = "Allow"
        Action    = "ec2-instance-connect:OpenTunnel"
        Resource  = aws_ec2_instance_connect_endpoint.listener.arn
        Condition = { NumericEquals = { "ec2-instance-connect:remotePort" = "22" } }
      },
    ]
  })
}
