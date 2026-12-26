variable "region" {
  description = "AWS region for the mock bank"
  type        = string
  default     = "us-east-1"
}

variable "profile" {
  description = "Local AWS CLI profile for the dedicated mockpay lab account"
  type        = string
  default     = "mockpay-lab"
}

variable "lab_account_id" {
  description = "12-digit dedicated lab account ID; guards against wrong-account runs"
  type        = string
}

variable "alert_email" {
  description = "Email address for budget alerts"
  type        = string
}

variable "monthly_budget" {
  description = "Monthly USD budget cap for the mock bank (serverless + Bedrock)"
  type        = string
  default     = "10"
}

variable "name_prefix" {
  description = "Prefix for all resource names"
  type        = string
  default     = "mockpay"
}

variable "lambda_runtime" {
  description = "Lambda Python runtime"
  type        = string
  default     = "python3.12"
}

variable "lambda_layer_arns" {
  description = <<-EOT
    Layer ARNs attached to every function. The vault encrypts PANs with
    AES-256-GCM from the `cryptography` package, which is NOT in the Lambda
    Python runtime, so a layer carrying `cryptography` must be supplied at
    deploy time (see README). Empty by default so `validate` needs no layer.
  EOT
  type        = list(string)
  default     = []
}

variable "assistant_model_id" {
  description = "Bedrock model id for the support assistant"
  type        = string
  default     = "anthropic.claude-3-5-haiku-20241022-v1:0"
}
