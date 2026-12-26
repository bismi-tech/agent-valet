# ---------------------------------------------------------------------------
# AWS Budgets — monthly cost alert for the posture stack.
#
# The amount (var.monthly_budget) and recipient (var.alert_email) are
# variables; the email is supplied via a gitignored terraform.tfvars and is
# never committed. Thresholds default to 50% / 80% / 100% of the budget,
# matching the pattern in the infra/ bootstrap root.
# ---------------------------------------------------------------------------

resource "aws_budgets_budget" "posture_monthly" {
  name         = "agent-valet-posture-monthly"
  budget_type  = "COST"
  limit_amount = var.monthly_budget
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "notification" {
    for_each = var.budget_alert_thresholds
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = [var.alert_email]
    }
  }
}
