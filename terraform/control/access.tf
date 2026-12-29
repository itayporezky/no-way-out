# What people may do with the timer. Bootstrap made these two roles. This layer only
# adds a policy to each, so removing the layer also removes the access.

locals {
  # An execution's ARN has the state machine's name in it, and ends in the lab ID
  executions = "arn:aws:states:us-east-1:${local.account}:execution:${aws_sfn_state_machine.delete.name}:*"
}

resource "aws_iam_role_policy" "operator" {
  name = "delete-timer"
  role = "range-operator"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "StartTimer"
        Effect   = "Allow"
        Action   = "states:StartExecution"
        Resource = aws_sfn_state_machine.delete.arn
      },
      {
        # Stop is for a lab that never got the lock, or that was deleted early
        Sid      = "StopAndSeeTimers"
        Effect   = "Allow"
        Action   = ["states:DescribeExecution", "states:StopExecution"]
        Resource = local.executions
      },
    ]
  })
}

resource "aws_iam_role_policy" "read" {
  name = "see-timer"
  role = "range-read"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "SeeTimer"
        Effect   = "Allow"
        Action   = ["states:DescribeStateMachine", "states:ListExecutions"]
        Resource = aws_sfn_state_machine.delete.arn
      },
      {
        Sid      = "SeeTimers"
        Effect   = "Allow"
        Action   = ["states:DescribeExecution", "states:GetExecutionHistory"]
        Resource = local.executions
      },
      {
        Sid      = "ReadJanitorLogs"
        Effect   = "Allow"
        Action   = ["logs:DescribeLogStreams", "logs:FilterLogEvents", "logs:GetLogEvents"]
        Resource = ["${aws_cloudwatch_log_group.janitor.arn}", "${aws_cloudwatch_log_group.janitor.arn}:*"]
      },
      {
        # Has the hash of the code, for 'just janitor-check'
        Sid      = "SeeJanitorVersion"
        Effect   = "Allow"
        Action   = ["lambda:GetFunctionConfiguration"]
        Resource = aws_lambda_function.janitor.arn
      },
    ]
  })
}
