# Key Vault — where the agent's task secrets live.
#
# RBAC authorization (not access policies), so grants are plain role
# assignments at a resource scope; see identity.tf, where the per-task
# identity gets exactly "Key Vault Secrets User" on this vault and nothing
# else. Public network access is off and the default network action is Deny.
#
# purge_protection is a variable: the lab leaves it off so a destroyed vault
# can be purged and its name reused; production should turn it on.

variable "key_vault_purge_protection" {
  type        = bool
  default     = false
  description = "Enable purge protection. Off in the lab so teardown is clean; on in production."
}

resource "azurerm_key_vault" "main" {
  name                = local.kv_name
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tenant_id           = data.azurerm_client_config.current.tenant_id
  sku_name            = "standard"

  rbac_authorization_enabled    = true
  purge_protection_enabled      = var.key_vault_purge_protection
  soft_delete_retention_days    = 7
  public_network_access_enabled = false

  network_acls {
    default_action = "Deny"
    bypass         = "AzureServices"
  }

  tags = local.common_tags
}

output "key_vault_id" { value = azurerm_key_vault.main.id }
output "key_vault_uri" { value = azurerm_key_vault.main.vault_uri }
