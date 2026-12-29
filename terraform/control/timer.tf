# The delete timer. 'range' starts one execution per lab, before it builds anything:
#   name = lab_id, input = {"lab_id": "...", "expires_at": "2030-01-31T12:00:00Z"}
#
# Wait until the lab expires, delete it, look again a minute later, free its slot.
# If that does not work, send an alert, fail, and keep the slot, so that no new lab gets
# the addresses of one that still exists.

locals {
  # One pass of the janitor over this lab. It fails while anything is left, so the
  # retry is what repeats the deleting: every 30 seconds, for at least 40 minutes. The
  # same retry helps if many labs expire together and AWS refuses some calls for a while.
  sweep = {
    Type     = "Task"
    Resource = "arn:aws:states:::lambda:invoke"
    Parameters = {
      FunctionName = aws_lambda_function.janitor.arn
      Payload      = { mode = "sweep", "lab_id.$" = "$.lab_id" }
    }
    ResultPath     = null # pass on lab_id and expires_at, not the answer
    TimeoutSeconds = 240  # longer than the Lambda's own limit
    Retry          = [{ ErrorEquals = ["States.ALL"], IntervalSeconds = 30, BackoffRate = 1, MaxAttempts = 80 }]
    Catch          = local.on_failure
  }

  on_failure = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.error", Next = "Alert" }]
}

resource "aws_sfn_state_machine" "delete" {
  name     = "no-way-out-delete"
  type     = "STANDARD" # can wait for hours, and AWS remembers it. Costs nothing while waiting.
  role_arn = aws_iam_role.timer.arn

  definition = jsonencode({
    Comment = "Deletes one lab when it expires"
    StartAt = "WaitUntilExpiry"
    States = {
      WaitUntilExpiry = {
        Type          = "Wait"
        TimestampPath = "$.expires_at"
        Next          = "Sweep"
      }

      Sweep = merge(local.sweep, { Next = "WaitForStragglers" })

      # AWS lists can be some seconds late, and a create that was cut off may still
      # have had a request under way. So one empty look is not enough.
      WaitForStragglers = { Type = "Wait", Seconds = 60, Next = "SweepAgain" }

      SweepAgain = merge(local.sweep, { Next = "ReleaseLock" })

      ReleaseLock = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.janitor.arn
          Payload      = { mode = "release", "lab_id.$" = "$.lab_id" }
        }
        ResultPath     = null
        TimeoutSeconds = 240
        Retry          = [{ ErrorEquals = ["States.ALL"], IntervalSeconds = 10, BackoffRate = 2, MaxAttempts = 5 }]
        Catch          = local.on_failure
        End            = true
      }

      Alert = {
        Type     = "Task"
        Resource = "arn:aws:states:::sns:publish"
        Parameters = {
          TopicArn    = aws_sns_topic.alerts.arn
          Subject     = "no-way-out: a lab was not deleted"
          "Message.$" = "States.Format('Lab {} is not cleaned up, and its slot stays taken. docs/deletion.md says what to do. The last error: {}', $.lab_id, States.JsonToString($.error))"
        }
        ResultPath = null
        Retry      = [{ ErrorEquals = ["States.ALL"], IntervalSeconds = 10, BackoffRate = 2, MaxAttempts = 5 }]
        Next       = "NotClean"
      }

      NotClean = {
        Type  = "Fail"
        Error = "NotClean"
        Cause = "Something is left of the lab, or its slot could not be freed"
      }
    }
  })
}

resource "aws_iam_role" "timer" {
  name = "no-way-out-timer"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "states.amazonaws.com" }
      Action    = "sts:AssumeRole"
      # Only for state machines in this account
      Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
    }]
  })
}

resource "aws_iam_role_policy" "timer" {
  name = "run-janitor-and-alert"
  role = aws_iam_role.timer.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.janitor.arn },
      { Effect = "Allow", Action = "sns:Publish", Resource = aws_sns_topic.alerts.arn },
    ]
  })
}
