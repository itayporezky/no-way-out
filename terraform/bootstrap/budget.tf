# This only sends email. It stops nothing, and AWS billing data is hours late.
resource "aws_budgets_budget" "monthly" {
  name         = "no-way-out-monthly"
  budget_type  = "COST"
  limit_amount = "25"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  # Count what was used, even while AWS credits are paying for it
  cost_types {
    include_credit = false
    include_refund = false
  }

  dynamic "notification" {
    for_each = [40, 100]

    content {
      notification_type          = "ACTUAL"
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      subscriber_email_addresses = [var.budget_email]
    }
  }
}
