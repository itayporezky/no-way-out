# The Lambda that deletes and checks (cmd/janitor). What it may do is in
# janitor_policy.tf.
resource "aws_lambda_function" "janitor" {
  function_name = "no-way-out-janitor"
  description   = "Deletes expired labs and looks for leftovers"
  role          = aws_iam_role.janitor.arn

  filename         = var.janitor_zip
  source_code_hash = filebase64sha256(var.janitor_zip)

  # A Go program is one file, which this runtime expects to be called bootstrap
  runtime       = "provided.al2023"
  architectures = ["arm64"] # cheaper than x86
  handler       = "bootstrap"

  # One pass takes seconds. The hourly check may look twice, a minute apart.
  timeout     = 180
  memory_size = 256

  environment {
    variables = {
      ALERT_TOPIC = aws_sns_topic.alerts.arn
      DATA_BUCKET = var.data_bucket
    }
  }

  # Without the group, the first run would have nowhere to write
  depends_on = [aws_cloudwatch_log_group.janitor]
}

resource "aws_cloudwatch_log_group" "janitor" {
  name              = "/aws/lambda/no-way-out-janitor"
  retention_in_days = 14
}

resource "aws_iam_role" "janitor" {
  name = "range-janitor"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# --- Where alerts go

resource "aws_sns_topic" "alerts" {
  name = "no-way-out-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}
