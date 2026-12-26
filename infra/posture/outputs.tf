output "config_bucket" {
  description = "Name of the AWS Config delivery S3 bucket."
  value       = aws_s3_bucket.config.id
}

output "config_recorder" {
  description = "Name of the AWS Config configuration recorder."
  value       = aws_config_configuration_recorder.this.name
}

output "securityhub_standards" {
  description = "Security Hub standard subscription ARNs that are enabled."
  value = [
    aws_securityhub_standards_subscription.fsbp.standards_arn,
    aws_securityhub_standards_subscription.cis.standards_arn,
  ]
}

output "budget_name" {
  description = "Name of the monthly cost budget."
  value       = aws_budgets_budget.posture_monthly.name
}
