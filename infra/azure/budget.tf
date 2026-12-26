# The budget alert — the FIRST resource applied.
#
# It is scoped to the whole subscription (not the resource group), so it covers
# spend from anything, including resources created before or outside this
# landing zone. Everything else in main.tf depends_on this resource, so a clean
# apply cannot create a billable resource before the alert is in place.
#
# The amount and the alert emails are variables with no real defaults; the
# emails are never committed (they live in terraform.tfvars).

variable "budget_amount" {
  type        = number
  default     = 50
  description = "Monthly budget in the subscription's billing currency. Kept well inside the $200 free-trial credit."
}

variable "budget_start_date" {
  type        = string
  default     = "2026-05-01T00:00:00Z"
  description = "First day of the month the budget starts (RFC3339). Azure requires the first of a month and rejects a start in the past — set it to the month you apply."
}

variable "budget_thresholds" {
  type        = list(number)
  default     = [50, 80, 100]
  description = "Percent-of-budget thresholds that each raise an Actual-cost alert."
}

variable "budget_alert_emails" {
  type        = list(string)
  description = "Email addresses that receive budget alerts. Set in terraform.tfvars — never commit real addresses."
}

resource "azurerm_consumption_budget_subscription" "monthly" {
  name            = "${local.name_prefix}-monthly"
  subscription_id = data.azurerm_subscription.current.id

  amount     = var.budget_amount
  time_grain = "Monthly"

  time_period {
    start_date = var.budget_start_date
  }

  # One Actual-cost alert per threshold. Forecasted alerts could be added the
  # same way with threshold_type = "Forecasted".
  dynamic "notification" {
    for_each = var.budget_thresholds
    content {
      enabled        = true
      threshold      = notification.value
      operator       = "GreaterThanOrEqualTo"
      threshold_type = "Actual"
      contact_emails = var.budget_alert_emails
    }
  }
}
