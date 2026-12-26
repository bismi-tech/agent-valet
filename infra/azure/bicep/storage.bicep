// One resource in Bicep: a secured storage account for the landing zone.
//
// The rest of the landing zone is Terraform (see ../ -- main.tf and friends).
// This single Bicep resource exists to exercise the `az deployment` path that
// later chats reuse, and to keep a Bicep example in the repo. Deploy it into
// the resource group Terraform created:
//
//   az deployment group create \
//     --resource-group rg-agent-valet-lab \
//     --template-file infra/azure/bicep/storage.bicep \
//     --parameters storageAccountName=<globally-unique-name>
//
// Validate without deploying (no spend):
//
//   az deployment group validate \
//     --resource-group rg-agent-valet-lab \
//     --template-file infra/azure/bicep/storage.bicep \
//     --parameters storageAccountName=<globally-unique-name>
//   az bicep build --file infra/azure/bicep/storage.bicep   # syntax only

targetScope = 'resourceGroup'

@description('Globally-unique storage account name: 3-24 lowercase letters and digits.')
@minLength(3)
@maxLength(24)
param storageAccountName string

@description('Region. Defaults to the resource group location.')
param location string = resourceGroup().location

@description('Tags applied to the account.')
param tags object = {
  Project: 'agent-valet'
  ManagedBy: 'bicep'
}

resource storageAccount 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageAccountName
  location: location
  tags: tags
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
    publicNetworkAccess: 'Disabled'
  }
}

output storageAccountId string = storageAccount.id
output storageAccountName string = storageAccount.name
