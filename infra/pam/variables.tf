# Self-contained variables for the PAM stack. No real IDs, emails or secrets
# live here; fill terraform.tfvars (gitignored) from terraform.tfvars.example.

variable "region" {
  description = "Region to apply in. Keep us-east-1: global console sign-in events land there."
  default     = "us-east-1"
}

variable "profile" {
  description = "AWS CLI profile for the lab/management account."
  default     = "cs6727-lab"
}

variable "lab_account_id" {
  description = "12-digit lab/management account ID; guards against wrong-account runs."
  type        = string
}

variable "target_account_id" {
  description = "Account the permission sets grant access to. Null => same as lab_account_id (Chat 14 points this at a member account)."
  type        = string
  default     = null
}

variable "alert_email" {
  description = "Email that receives break-glass alerts. Confirm the SNS subscription after apply."
  type        = string
}

variable "readonly_group" {
  description = "Identity Center group (DisplayName) assigned the ReadOnly permission set."
  default     = "AgentValet-ReadOnly"
}

variable "poweruser_group" {
  description = "Identity Center group (DisplayName) assigned the PowerUser permission set."
  default     = "AgentValet-PowerUser"
}

variable "admin_eligible_group" {
  description = "Group of users ELIGIBLE to request Admin via TEAM. Referenced by the TEAM eligibility policy (README); intentionally NOT assigned to the Admin permission set here."
  default     = "AgentValet-AdminEligible"
}
