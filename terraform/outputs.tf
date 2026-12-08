output "app_url" {
  value = "https://${azurerm_container_app.app.ingress[0].fqdn}"
}

# So a new run of deploy_azure.py offers the same Blue Teamers again. Personal data, so sensitive.
output "blue_team_emails" {
  value     = join(",", var.blue_team_emails)
  sensitive = true
}

# Every security event of the last day from the kept log, newest first, split into columns (events.py writes one JSON
# line each); the lines arrive a few minutes after they happen.
output "security_log_command" {
  value = "az monitor log-analytics query --workspace ${azurerm_log_analytics_workspace.main.workspace_id} --analytics-query \"ContainerAppConsoleLogs_CL | where TimeGenerated > ago(1d) and Log_s startswith '{' | extend e = parse_json(Log_s) | project TimeGenerated, level = tostring(e.level), category = tostring(e.category), event = tostring(e.event), ip = tostring(e.ip) | order by TimeGenerated desc\" -o table"
}

# The identity the deploy job signs in as, for GitHub (deploy_azure.py). Not a secret; null without deploy_from_github.
output "deploy_client_id" {
  value = one(azurerm_user_assigned_identity.deploy[*].client_id)
}

# For deploy_azure.py, which opens the window of this rule around every deploy (alerts.tf).
output "deploy_mute_rule_id" {
  value = azurerm_monitor_alert_processing_rule_suppression.deploy.id
}
