# Deploying from GitHub (MIT-44): an identity for a job in the environment azure only, through OIDC without a password
# or key, that may only change the container app. Only with deploy_from_github.
resource "azurerm_user_assigned_identity" "deploy" {
  count               = var.deploy_from_github ? 1 : 0
  name                = "id-${local.name}-deploy"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.tags
}

# Only a token of a job in the environment azure, which allows only main and waits for an approval.
resource "azurerm_federated_identity_credential" "github" {
  count                     = var.deploy_from_github ? 1 : 0
  name                      = "github-environment-azure"
  user_assigned_identity_id = azurerm_user_assigned_identity.deploy[0].id
  issuer                    = "https://token.actions.githubusercontent.com"
  audience                  = ["api://AzureADTokenExchange"]
  subject                   = "${var.github_oidc_prefix}:environment:azure"
}

# Only what replacing the image needs; not the resource group, or it could change the database too.
resource "azurerm_role_definition" "deploy" {
  count       = var.deploy_from_github ? 1 : 0
  name        = "Deploy image of ${local.unique}"
  scope       = azurerm_resource_group.main.id
  description = "Replace the image of the container app of the notes app (MIT-44)."

  permissions {
    actions = [
      "Microsoft.App/containerApps/read",
      "Microsoft.App/containerApps/write",
      "Microsoft.App/containerApps/revisions/read",
    ]
  }

  assignable_scopes = [azurerm_resource_group.main.id]
}

resource "azurerm_role_assignment" "deploy" {
  count              = var.deploy_from_github ? 1 : 0
  scope              = azurerm_container_app.app.id
  role_definition_id = azurerm_role_definition.deploy[0].role_definition_resource_id
  principal_id       = azurerm_user_assigned_identity.deploy[0].principal_id
}

# A deployment from before deploy_from_github keeps these resources instead of making them again.
moved {
  from = azurerm_user_assigned_identity.deploy
  to   = azurerm_user_assigned_identity.deploy[0]
}

moved {
  from = azurerm_federated_identity_credential.github
  to   = azurerm_federated_identity_credential.github[0]
}

moved {
  from = azurerm_role_definition.deploy
  to   = azurerm_role_definition.deploy[0]
}

moved {
  from = azurerm_role_assignment.deploy
  to   = azurerm_role_assignment.deploy[0]
}
