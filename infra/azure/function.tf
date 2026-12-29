# The agent task as a Linux Function on a Consumption (Y1) plan.
#
# It runs as the per-task user-assigned identity from identity.tf, so the only
# data-plane access it has is "Key Vault Secrets User" on the one vault. The
# Function's own runtime storage uses an access key read from the storage
# account it creates (kept in state, never in the repo), so the task identity
# is not widened just to host the Function.

resource "azurerm_storage_account" "functions" {
  name                     = "st${local.sa_name_compact}fn${var.unique_suffix}"
  resource_group_name      = azurerm_resource_group.main.name
  location                 = azurerm_resource_group.main.location
  account_tier             = "Standard"
  account_replication_type = "LRS"

  min_tls_version                 = "TLS1_2"
  https_traffic_only_enabled      = true
  allow_nested_items_to_be_public = false

  tags = local.common_tags
}

resource "azurerm_service_plan" "functions" {
  name                = "plan-${local.name_prefix}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  os_type             = "Linux"
  sku_name            = "Y1" # Consumption: pay per execution, generous free grant.
  tags                = local.common_tags
}

resource "azurerm_linux_function_app" "main" {
  name                = "func-${local.name_prefix}${var.unique_suffix}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  service_plan_id     = azurerm_service_plan.functions.id

  storage_account_name       = azurerm_storage_account.functions.name
  storage_account_access_key = azurerm_storage_account.functions.primary_access_key

  https_only                  = true
  functions_extension_version = "~4"

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.task.id]
  }

  site_config {
    minimum_tls_version = "1.2"
    application_stack {
      python_version = "3.11"
    }
  }

  # The function reads its secrets from the one vault it is scoped to.
  app_settings = {
    KEY_VAULT_URI            = azurerm_key_vault.main.vault_uri
    AZURE_CLIENT_ID          = azurerm_user_assigned_identity.task.client_id
    WEBSITE_RUN_FROM_PACKAGE = "1"
  }

  tags = local.common_tags
}

output "function_app_name" { value = azurerm_linux_function_app.main.name }
