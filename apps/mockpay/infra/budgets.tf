# Budget alert for the mock bank.
#
# MERGE-TIME CONSOLIDATION: this duplicates the dynamic-notification budget
# pattern from Chat 03 (infra/posture/budgets.tf). It is kept self-contained
# here on purpose — Chat 03 is not on main yet, and this stack must stand alone.
# When both land, extract a shared budget module and have both roots call it.

resource "aws_budgets_budget" "monthly" {
  name         = "${local.prefix}-monthly"
  budget_type  = "COST"
  limit_amount = var.monthly_budget
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "notification" {
    for_each = [50, 80, 100]
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = [var.alert_email]
    }
  }
}
