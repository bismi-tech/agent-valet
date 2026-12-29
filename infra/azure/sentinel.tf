# Microsoft Sentinel on the landing-zone workspace.
#
# Onboarding enables Sentinel on the existing Log Analytics workspace. New
# Sentinel workspaces get a free-data-ingestion trial (31 days at the time of
# writing); after that it is billed per GB on top of Log Analytics. Record the
# trial start/end alongside the costs so the free window is not missed
# (docs/azure/BASELINE.md).
#
# Data connectors and analytics rules are deliberately NOT created here: they
# belong to the detection work in a later chat and would start billing as soon
# as they ingest. This resource only flips Sentinel on.

resource "azurerm_sentinel_log_analytics_workspace_onboarding" "main" {
  workspace_id                 = azurerm_log_analytics_workspace.main.id
  customer_managed_key_enabled = false
}
