# Azure Policy guardrails for the landing zone.
#
# Three rules, assigned at the resource-group scope so they govern everything
# the agent creates here without touching the rest of the subscription:
#   1. Deny public IPs on VM network interfaces (custom definition).
#   2. Require a Project tag on resources (built-in, deny).
#   3. Restrict resources to the allowed regions (built-in, deny).
#
# The built-ins are looked up by display name so no policy GUIDs are hardcoded.
# The lookups and the assignments are evaluated at plan time, not during
# `validate`.

# --- 1. Deny public IPs on VM NICs ----------------------------------------

resource "azurerm_policy_definition" "deny_vm_public_ip" {
  name         = "${local.name_prefix}-deny-vm-public-ip"
  policy_type  = "Custom"
  mode         = "All"
  display_name = "Deny public IPs on network interfaces (agent-valet)"
  description  = "The agent's workloads reach the network through the VNet only; a NIC with a public IP is denied."

  policy_rule = jsonencode({
    if = {
      allOf = [
        {
          field  = "type"
          equals = "Microsoft.Network/networkInterfaces"
        },
        {
          field  = "Microsoft.Network/networkInterfaces/ipConfigurations[*].publicIPAddress.id"
          exists = "true"
        }
      ]
    }
    then = {
      effect = "deny"
    }
  })
}

resource "azurerm_resource_group_policy_assignment" "deny_vm_public_ip" {
  name                 = "deny-vm-public-ip"
  resource_group_id    = azurerm_resource_group.main.id
  policy_definition_id = azurerm_policy_definition.deny_vm_public_ip.id
  description          = "No public IPs on NICs in the landing zone."
}

# --- 2. Require a Project tag ----------------------------------------------

data "azurerm_policy_definition" "require_tag" {
  display_name = "Require a tag on resources"
}

resource "azurerm_resource_group_policy_assignment" "require_tag" {
  name                 = "require-project-tag"
  resource_group_id    = azurerm_resource_group.main.id
  policy_definition_id = data.azurerm_policy_definition.require_tag.id
  description          = "Every taggable resource must carry a Project tag."

  parameters = jsonencode({
    tagName = { value = "Project" }
  })
}

# --- 3. Allowed locations ---------------------------------------------------

data "azurerm_policy_definition" "allowed_locations" {
  display_name = "Allowed locations"
}

resource "azurerm_resource_group_policy_assignment" "allowed_locations" {
  name                 = "allowed-locations"
  resource_group_id    = azurerm_resource_group.main.id
  policy_definition_id = data.azurerm_policy_definition.allowed_locations.id
  description          = "Resources may only be created in the allowed regions."

  parameters = jsonencode({
    listOfAllowedLocations = { value = var.allowed_locations }
  })
}
