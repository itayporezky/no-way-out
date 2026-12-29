# Runs the janitor's check every hour. It finds what the timers cannot: things without
# our tags, and labs whose timer was stopped or never started.
resource "aws_scheduler_schedule" "audit" {
  name                = "no-way-out-audit"
  schedule_expression = "rate(1 hour)"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_function.janitor.arn
    role_arn = aws_iam_role.audit.arn
    input    = jsonencode({ mode = "audit" })
  }
}

resource "aws_iam_role" "audit" {
  name = "no-way-out-audit"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "scheduler.amazonaws.com" }
      Action    = "sts:AssumeRole"
      # Only for schedules in this account
      Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
    }]
  })
}

resource "aws_iam_role_policy" "audit" {
  name = "run-janitor"
  role = aws_iam_role.audit.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.janitor.arn },
    ]
  })
}
