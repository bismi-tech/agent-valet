# Log Analytics — the audit sink for the landing zone.
#
# The Key Vault's AuditEvent logs flow here, which is where the agent's
# data-plane access (every secret read) becomes reviewable. Microsoft Sentinel
# is onboarded onto this same workspace (see sentinel.tf).

resource "azurerm_log_analytics_workspace" "main" {
  name                = "log-${local.name_prefix}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  tags                = local.common_tags
}

# Send Key Vault audit events to the workspace. This is the trail that shows
# which task identity read which secret, and when.
resource "azurerm_monitor_diagnostic_setting" "keyvault" {
  name                       = "kv-to-law"
  target_resource_id         = azurerm_key_vault.main.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id

  enabled_log {
    category = "AuditEvent"
  }

  enabled_metric {
    category = "AllMetrics"
  }
}

output "log_analytics_workspace_id" { value = azurerm_log_analytics_workspace.main.id }
