output "identity_center_instance_arn" {
  description = "The Identity Center instance these permission sets live in."
  value       = local.instance_arn
}

output "readonly_permission_set_arn" {
  value = aws_ssoadmin_permission_set.readonly.arn
}

output "poweruser_permission_set_arn" {
  value = aws_ssoadmin_permission_set.poweruser.arn
}

output "admin_permission_set_arn" {
  description = "Defined but unassigned. TEAM references this ARN to grant Admin just-in-time."
  value       = aws_ssoadmin_permission_set.admin.arn
}

output "breakglass_user_arn" {
  value = aws_iam_user.breakglass.arn
}

output "breakglass_role_arn" {
  value = aws_iam_role.breakglass.arn
}

output "breakglass_sns_topic_arn" {
  description = "Subscribe/confirm alert recipients here."
  value       = aws_sns_topic.breakglass_alerts.arn
}

output "breakglass_event_rule" {
  value = aws_cloudwatch_event_rule.breakglass.name
}

output "pam_groups" {
  description = "Group DisplayNames this stack expects. admin_eligible is for the TEAM eligibility policy only."
  value = {
    readonly       = var.readonly_group
    poweruser      = var.poweruser_group
    admin_eligible = var.admin_eligible_group
  }
}
