# Per-task managed identity — the point of Agent Valet on Azure.
#
# A task gets a user-assigned managed identity with exactly ONE role at
# exactly ONE resource scope. No subscription- or resource-group-wide grants:
# the blast radius of a task is a single resource and a single action set.
#
# This file is the template. To add another task, copy it, change var.task_name
# and the one role_assignment below to the single resource and role that task
# needs. The Function in function.tf runs as the identity created here.

variable "task_name" {
  type        = string
  default     = "secret-reader"
  description = "Short name of the task this identity serves. One identity per task."
}

resource "azurerm_user_assigned_identity" "task" {
  name                = "id-${local.name_prefix}-${var.task_name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags
}

# The single narrow grant: read secrets from ONE Key Vault. The scope is the
# vault's resource id, not the resource group or the subscription. Swap the
# role and scope per task; keep it to one of each.
resource "azurerm_role_assignment" "task_secret_reader" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.task.principal_id
}

output "task_identity_client_id" { value = azurerm_user_assigned_identity.task.client_id }
output "task_identity_principal_id" { value = azurerm_user_assigned_identity.task.principal_id }
