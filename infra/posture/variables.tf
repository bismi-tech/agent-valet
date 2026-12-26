variable "region" {
  description = "AWS region for the posture stack."
  type        = string
  default     = "us-east-1"
}

variable "profile" {
  description = "Local AWS CLI profile with admin on the lab account."
  type        = string
  default     = "cs6727-lab"
}

variable "lab_account_id" {
  description = "12-digit lab account ID; guards against wrong-account runs. Supply via a gitignored terraform.tfvars."
  type        = string
}

variable "alert_email" {
  description = "Email address for budget alerts. Supply via a gitignored terraform.tfvars; never commit it."
  type        = string
}

variable "monthly_budget" {
  description = "Monthly cost budget in USD."
  type        = string
  default     = "20"
}

variable "budget_alert_thresholds" {
  description = "Percent-of-budget thresholds that each trigger an alert email."
  type        = list(number)
  default     = [50, 80, 100]
}

variable "cis_version" {
  description = "CIS AWS Foundations Benchmark version for the Security Hub subscription (regional standards ARN form, e.g. 1.4.0)."
  type        = string
  default     = "1.4.0"
}
