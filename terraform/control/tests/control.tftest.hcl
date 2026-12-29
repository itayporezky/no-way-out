# Checks the promises that matter most, with a fake AWS. No account is needed. This
# reads our code: only a real expired lab shows that the timer works.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/fake" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:123456789012:function:no-way-out-janitor" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-east-1:123456789012:no-way-out-alerts" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:123456789012:log-group:janitor" }
  }
  mock_resource "aws_sfn_state_machine" {
    defaults = { arn = "arn:aws:states:us-east-1:123456789012:stateMachine:no-way-out-delete" }
  }
}

variables {
  alert_email = "nobody@example.com"
  data_bucket = "example-data"
  janitor_zip = "versions.tf" # any file will do, so the tests need no build
}

run "janitor_can_only_delete_labs" {
  # Every EC2 action that is not a question must check both tags. In the hub, it may only
  # delete routes.
  assert {
    condition = {
      for s in jsondecode(aws_iam_role_policy.janitor.policy).Statement : s.Sid => s.Condition
      if length(regexall("\"ec2:(?:Describe)?", jsonencode(s.Action))) != length(regexall("\"ec2:Describe", jsonencode(s.Action)))
      } == {
      DeleteLabThings = { StringEquals = {
        "aws:ResourceTag/project" = "no-way-out"
        "aws:ResourceTag/layer"   = "lab"
      } }
      DeleteRoutesInTheHub = { StringEquals = {
        "aws:ResourceTag/project" = "no-way-out"
        "aws:ResourceTag/layer"   = "hub"
      } }
    }
    error_message = "The janitor may only change things of a lab, and routes in the hub."
  }

  assert {
    condition = [
      for s in jsondecode(aws_iam_role_policy.janitor.policy).Statement : [s.Action, s.Resource]
      if s.Sid == "DeleteRoutesInTheHub"
    ] == [["ec2:DeleteRoute", "arn:aws:ec2:us-east-1:123456789012:route-table/*"]]
    error_message = "In the hub, the janitor may delete routes and nothing else."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.janitor.policy).Statement :
      !strcontains(jsonencode(s.Action), "*") && s.Effect == "Allow"
    ])
    error_message = "The janitor's actions must be named one by one."
  }

  assert {
    condition = toset(flatten([
      for s in jsondecode(aws_iam_role_policy.janitor.policy).Statement : [
        for action in flatten([s.Action]) : "${action} ${s.Resource}"
      ] if strcontains(jsonencode(s.Action), "s3:")
      ])) == toset([
      "s3:DeleteObject arn:aws:s3:::example-data/lab/slots/*",
      "s3:GetObject arn:aws:s3:::example-data/lab/slots/*",
      "s3:GetObject arn:aws:s3:::example-data/control/*",
      "s3:ListBucket arn:aws:s3:::example-data",
    ])
    error_message = "The janitor may only read and remove lock files, and read control/."
  }

  assert {
    condition = [
      for s in jsondecode(aws_iam_role_policy.janitor.policy).Statement : s.Sid if s.Resource == "*"
    ] == ["SeeEc2"]
    error_message = "Only the EC2 questions may cover the whole account."
  }
}

run "timer" {
  assert {
    condition     = aws_sfn_state_machine.delete.name == "no-way-out-delete" && aws_sfn_state_machine.delete.type == "STANDARD"
    error_message = "'range' starts this machine by name, and only STANDARD can wait for hours."
  }

  # The way through when all goes well
  assert {
    condition = [
      for name in ["WaitUntilExpiry", "Sweep", "WaitForStragglers", "SweepAgain"] :
      jsondecode(aws_sfn_state_machine.delete.definition).States[name].Next
    ] == ["Sweep", "WaitForStragglers", "SweepAgain", "ReleaseLock"]
    error_message = "The lock may only be released after two sweeps that found nothing."
  }

  assert {
    condition     = jsondecode(aws_sfn_state_machine.delete.definition).States.WaitUntilExpiry.TimestampPath == "$.expires_at"
    error_message = "The timer must wait for the time in its input."
  }

  assert {
    condition = alltrue([
      for name in ["Sweep", "SweepAgain"] : alltrue([
        for retry in jsondecode(aws_sfn_state_machine.delete.definition).States[name].Retry :
        retry.ErrorEquals == ["States.ALL"] && retry.BackoffRate == 1
        && retry.IntervalSeconds * retry.MaxAttempts >= 30 * 60
      ])
    ])
    error_message = "Deleting must be tried again after every error, for at least 30 minutes."
  }

  # And when it does not
  assert {
    condition = alltrue([
      for name in ["Sweep", "SweepAgain", "ReleaseLock"] :
      jsondecode(aws_sfn_state_machine.delete.definition).States[name].Catch
      == [{ ErrorEquals = ["States.ALL"], ResultPath = "$.error", Next = "Alert" }]
    ])
    error_message = "Every step that fails for good must end in an alert."
  }

  assert {
    condition = (
      jsondecode(aws_sfn_state_machine.delete.definition).States.Alert.Next == "NotClean"
      && jsondecode(aws_sfn_state_machine.delete.definition).States.NotClean.Type == "Fail"
    )
    error_message = "After an alert the execution must fail, and must not release the lock."
  }
}

run "people" {
  assert {
    condition = [
      for s in jsondecode(aws_iam_role_policy.operator.policy).Statement : [s.Action, s.Resource]
      ] == [
      ["states:StartExecution", "arn:aws:states:us-east-1:123456789012:stateMachine:no-way-out-delete"],
      [["states:DescribeExecution", "states:StopExecution"], "arn:aws:states:us-east-1:123456789012:execution:no-way-out-delete:*"],
    ]
    error_message = "The operator may start, stop and see executions of this timer, and nothing else."
  }

  # All inline policies of a role share a limit of 10240 characters. Bootstrap may use 8140
  # of them, terraform/listener 600 and this layer 400.
  assert {
    condition     = length(aws_iam_role_policy.operator.policy) <= 400
    error_message = "This leaves too little room next to the other policies of range-operator."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.read.policy).Statement :
      s.Resource != "*" && alltrue([
        for action in s.Action : can(regex("^(?:(?:states|logs):(?:Describe|Get|List|Filter)[A-Za-z]+|lambda:GetFunctionConfiguration)$", action))
      ])
    ])
    error_message = "range-read may only look at the timer, its logs and the version of the janitor."
  }
}

run "hourly_check" {
  assert {
    condition = (
      aws_scheduler_schedule.audit.schedule_expression == "rate(1 hour)"
      && jsondecode(aws_scheduler_schedule.audit.target[0].input) == { mode = "audit" }
    )
    error_message = "The check must run every hour, and must be an audit."
  }

  assert {
    condition     = aws_cloudwatch_log_group.janitor.retention_in_days <= 30
    error_message = "Logs must not pile up."
  }
}

run "alarms" {
  # The most important one: no check at all must count as bad
  assert {
    condition = (
      aws_cloudwatch_metric_alarm.audit_silent.treat_missing_data == "breaching"
      && aws_cloudwatch_metric_alarm.audit_silent.comparison_operator == "LessThanThreshold"
      && aws_cloudwatch_metric_alarm.audit_silent.threshold == 1
    )
    error_message = "Silence of the hourly check must be an alarm."
  }

  # The check runs once an hour, so a shorter period would have gaps
  assert {
    condition     = aws_cloudwatch_metric_alarm.audit_silent.period == 3600
    error_message = "Every period must be long enough for one check."
  }

  assert {
    condition = (
      aws_cloudwatch_metric_alarm.audit_silent.metric_name == aws_cloudwatch_log_metric_filter.audit_finished.metric_transformation[0].name
      && aws_cloudwatch_metric_alarm.audit_silent.namespace == aws_cloudwatch_log_metric_filter.audit_finished.metric_transformation[0].namespace
      && aws_cloudwatch_log_metric_filter.audit_finished.log_group_name == aws_cloudwatch_log_group.janitor.name
    )
    error_message = "The alarm must watch the number that comes from the janitor's log."
  }

  assert {
    condition = (
      aws_cloudwatch_metric_alarm.timer_failed.metric_name == "ExecutionsFailed"
      && aws_cloudwatch_metric_alarm.timer_failed.dimensions == tomap({ StateMachineArn = aws_sfn_state_machine.delete.arn })
    )
    error_message = "The second alarm must watch the delete timer."
  }

  assert {
    condition = alltrue([
      for alarm in [aws_cloudwatch_metric_alarm.audit_silent, aws_cloudwatch_metric_alarm.timer_failed] :
      alarm.alarm_actions == toset([aws_sns_topic.alerts.arn])
    ])
    error_message = "Both alarms must send the email."
  }
}
