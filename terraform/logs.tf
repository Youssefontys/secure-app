# The security log (MIT-31): the output of the app, kept where the app cannot wipe it.
resource "azurerm_log_analytics_workspace" "main" {
  name                = "log-${local.unique}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  sku                 = "PerGB2018"
  # The IP address and username are personal data: 30 days and then really gone, not a day later.
  retention_in_days                       = 30
  immediate_data_purge_on_30_days_enabled = true
  # A cost brake: past it, collecting stops until the next day, without warning. 1 GB leaves room for the hacking week.
  daily_quota_gb = 1
  tags           = local.tags
}
