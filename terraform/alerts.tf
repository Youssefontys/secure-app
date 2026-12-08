# A mail on a lockout (MIT-37): keeping the log is not enough, someone must also see it.
resource "azurerm_monitor_action_group" "security" {
  name                = "ag-${local.name}-security"
  resource_group_name = azurerm_resource_group.main.name
  short_name          = "notes"
  tags                = local.tags

  email_receiver {
    name                    = "admin"
    email_address           = var.alert_email
    use_common_alert_schema = true
  }

  # The Blue Teamers get the same mail, not the log.
  dynamic "email_receiver" {
    for_each = var.blue_team_emails
    content {
      name                    = "blue-${email_receiver.key + 1}"
      email_address           = email_receiver.value
      use_common_alert_schema = true
    }
  }
}

# What mails, one query each on the log of the app: the lockout of MIT-37, and what a lockout does not show.
locals {
  log = "ContainerAppConsoleLogs_CL | where Log_s has"
  alerts = {
    lockout = {
      description = "A counter of the attempt limits was locked (lockout_started, MIT-10)."
      query       = "${local.log} \"lockout_started\""
      window      = "PT5M"
      above       = 0
    }
    unreadable = {
      description = "A stored value did not decrypt: changed or moved in the database, or another key (note_unreadable)."
      query       = "${local.log} \"note_unreadable\""
      window      = "PT5M"
      above       = 0
    }
    error = {
      description = "The app logged an unexpected error (MIT-25)."
      query       = "${local.log} \"Unexpected error\""
      window      = "PT5M"
      above       = 0
    }
    # More than one address can do before it is locked (20, in hackmode 100): so several addresses, or many names.
    failed-logins = {
      description = "More failed logins in 15 minutes than one address can make before it is locked (login_failed)."
      query       = "${local.log} \"login_failed\""
      window      = "PT15M"
      above       = var.throttle_ip_mode == "hackweek" ? 120 : 25
    }
    # A SecretGet by anyone but the identity of the app or of the schema job. A managed identity has its object id in
    # claim.oid, a person in the long objectidentifier claim (both measured, 18 and 19-11-2026); coalesce() tries both.
    keyvault-read = {
      description = "A Key Vault secret was read by something other than the app's own identity."
      query       = "AZKVAuditLogs | where OperationName == \"SecretGet\" | extend caller = tostring(coalesce(parse_json(Identity).claim.oid, parse_json(Identity).claim[\"http://schemas.microsoft.com/identity/claims/objectidentifier\"])) | where caller !in (\"${azurerm_user_assigned_identity.app.principal_id}\", \"${azurerm_user_assigned_identity.schema.principal_id}\")"
      window      = "PT15M"
      above       = 0
    }
    # Only unplanned problems: a cold start (ProbeFailed), a job that exits with 0, and ScaledObjectDeleted after every
    # deploy are normal warnings (measured 17 to 19-11-2026).
    restart = {
      description = "A replica of the container app had an unplanned problem (not a cold start warming up, not a job container exiting cleanly)."
      query       = "ContainerAppSystemLogs_CL | where Type_s == \"Warning\" | where Reason_s !in (\"ProbeFailed\", \"ScaledObjectDeleted\") | where not(Log_s has \"exit code '0'\")"
      window      = "PT15M"
      above       = 0
    }
  }
}

# Every 5 minutes (€1.32 a month per alert): log lines arrive minutes late anyway.
resource "azurerm_monitor_scheduled_query_rules_alert_v2" "security" {
  for_each             = local.alerts
  name                 = "alert-${local.name}-${each.key}"
  resource_group_name  = azurerm_resource_group.main.name
  location             = azurerm_resource_group.main.location
  scopes               = [azurerm_log_analytics_workspace.main.id]
  description          = each.value.description
  severity             = 2
  evaluation_frequency = "PT5M"
  window_duration      = each.value.window
  # 30 minutes quiet after a mail: one attack mails once, and it is the same window as a deploy in deploy_azure.py.
  mute_actions_after_alert_duration = "PT30M"
  # In a new workspace the table only exists after the first log line; otherwise Azure refuses the rule at creation.
  skip_query_validation = true
  tags                  = local.tags

  # An own identity, as Microsoft recommends; without it the rule reads with the rights of whoever changed it last.
  identity {
    type = "SystemAssigned"
  }

  criteria {
    query                   = each.value.query
    time_aggregation_method = "Count"
    operator                = "GreaterThan"
    threshold               = each.value.above
  }

  action {
    action_groups = [azurerm_monitor_action_group.security.id]
  }
}

# Only reading in this one workspace, per alert.
resource "azurerm_role_assignment" "alert_reader" {
  for_each             = azurerm_monitor_scheduled_query_rules_alert_v2.security
  scope                = azurerm_log_analytics_workspace.main.id
  role_definition_name = "Log Analytics Reader"
  principal_id         = each.value.identity[0].principal_id
}

# Holds back the three mails a deploy causes itself (Key Vault reads, a restart, new roles), only in the window that
# deploy_azure.py opens around Terraform; a new rule starts with one hour. The alerts still fire, marked as suppressed.
# The subscription as scope: not every role a deploy assigns is in this resource group.
resource "azurerm_monitor_alert_processing_rule_suppression" "deploy" {
  name                = "apr-${local.name}-deploy"
  resource_group_name = azurerm_resource_group.main.name
  scopes              = ["/subscriptions/${data.azurerm_client_config.current.subscription_id}"]
  description         = "Holds back the mails a deploy causes itself, in the window deploy_azure.py opens."
  tags                = local.tags

  # Names, not references: the role alert has to wait for this rule, so this rule cannot refer to it.
  condition {
    alert_rule_name {
      operator = "Equals"
      values   = ["alert-${local.name}-keyvault-read", "alert-${local.name}-restart", "alert-${local.name}-roles"]
    }
  }

  schedule {
    effective_from  = formatdate("YYYY-MM-DD'T'hh:mm:ss", timestamp())
    effective_until = formatdate("YYYY-MM-DD'T'hh:mm:ss", timeadd(timestamp(), "1h"))
    time_zone       = "UTC"
  }

  # After creation deploy_azure.py owns the window; otherwise every plan would move it.
  lifecycle {
    ignore_changes = [schedule]
  }
}

# A role assigned anywhere in the subscription, from the free activity log: with the sign-in of the administrator
# someone can give themselves any role. Only Succeeded (Azure logs Started too), after the roles of Terraform itself.
resource "azurerm_monitor_activity_log_alert" "roles" {
  name                = "alert-${local.name}-roles"
  resource_group_name = azurerm_resource_group.main.name
  location            = "global"
  scopes              = ["/subscriptions/${data.azurerm_client_config.current.subscription_id}"]
  description         = "A role was assigned in the subscription."
  tags                = local.tags

  depends_on = [
    azurerm_monitor_alert_processing_rule_suppression.deploy,
    azurerm_role_assignment.alert_reader,
    azurerm_role_assignment.app_secrets,
    azurerm_role_assignment.deploy,
    azurerm_role_assignment.kv_operator,
    azurerm_role_assignment.schema_secrets,
  ]

  criteria {
    category       = "Administrative"
    operation_name = "Microsoft.Authorization/roleAssignments/write"
    statuses       = ["Succeeded"]
  }

  action {
    action_group_id = azurerm_monitor_action_group.security.id
  }
}

# A mail at every 25% of 20 euros a month: not a security event, but a run-away cost should not go unnoticed.
resource "azurerm_consumption_budget_resource_group" "main" {
  name              = "budget-${local.name}"
  resource_group_id = azurerm_resource_group.main.id

  amount     = 20
  time_grain = "Monthly"

  # The first of the month it is made in: Azure refuses a start before the current month. After that it stays.
  time_period {
    start_date = formatdate("YYYY-MM-01'T'00:00:00Z", timestamp())
  }

  lifecycle {
    ignore_changes = [time_period]
  }

  dynamic "notification" {
    for_each = [25, 50, 75, 100]
    content {
      threshold      = notification.value
      operator       = "GreaterThanOrEqualTo"
      contact_groups = [azurerm_monitor_action_group.security.id]
    }
  }
}
