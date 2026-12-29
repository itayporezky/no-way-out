# Notices when the things that should send an email are broken themselves.
#
# There is no alarm for errors of the Lambda: a sweep fails on purpose until nothing is
# left of a lab, so that alarm would go off for every lab.

# cmd/janitor writes this line at the end of every check that worked
resource "aws_cloudwatch_log_metric_filter" "audit_finished" {
  name           = "audit-finished"
  log_group_name = aws_cloudwatch_log_group.janitor.name
  pattern        = "\"audit finished\""

  metric_transformation {
    namespace = "no-way-out"
    name      = "AuditsFinished"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "audit_silent" {
  alarm_name        = "no-way-out-audit-silent"
  alarm_description = "The hourly check has not finished for 3 hours, so nobody looks for leftovers. See docs/deletion.md."

  namespace           = aws_cloudwatch_log_metric_filter.audit_finished.metric_transformation[0].namespace
  metric_name         = aws_cloudwatch_log_metric_filter.audit_finished.metric_transformation[0].name
  statistic           = "Sum"
  comparison_operator = "LessThanThreshold"
  threshold           = 1
  period              = 3600
  evaluation_periods  = 3

  # Without a check there is no line, so there is no number either
  treat_missing_data = "breaching"

  alarm_actions = [aws_sns_topic.alerts.arn]
  ok_actions    = [aws_sns_topic.alerts.arn]
}

# The timer sends an email before it fails. This one still comes if that did not work.
resource "aws_cloudwatch_metric_alarm" "timer_failed" {
  alarm_name        = "no-way-out-timer-failed"
  alarm_description = "A delete timer failed, so a lab may still exist. See docs/deletion.md."

  namespace           = "AWS/States"
  metric_name         = "ExecutionsFailed"
  dimensions          = { StateMachineArn = aws_sfn_state_machine.delete.arn }
  statistic           = "Sum"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  threshold           = 1
  period              = 300
  evaluation_periods  = 1
  treat_missing_data  = "notBreaching" # no timer went off

  alarm_actions = [aws_sns_topic.alerts.arn]
}
