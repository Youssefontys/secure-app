# An own domain: two records in its DNS zone. The zone is made once by deploy_azure.py and kept by undo; the records go
# with undo, so no CNAME points to an app that is gone (subdomain takeover).
data "azurerm_dns_zone" "own" {
  count               = var.dns_zone == "" || var.dns_name == "" ? 0 : 1
  name                = var.dns_zone
  resource_group_name = "rg-${local.name}-dns"
}

# Sends visitors to the app, also after a new environment gives it a new address.
resource "azurerm_dns_cname_record" "app" {
  count               = length(data.azurerm_dns_zone.own)
  name                = var.dns_name
  zone_name           = data.azurerm_dns_zone.own[0].name
  resource_group_name = data.azurerm_dns_zone.own[0].resource_group_name
  ttl                 = 300
  record              = azurerm_container_app.app.ingress[0].fqdn
  tags                = local.tags
}

# Proves to Azure that the domain belongs to this subscription.
resource "azurerm_dns_txt_record" "asuid" {
  count               = length(data.azurerm_dns_zone.own)
  name                = "asuid.${var.dns_name}"
  zone_name           = data.azurerm_dns_zone.own[0].name
  resource_group_name = data.azurerm_dns_zone.own[0].resource_group_name
  ttl                 = 300
  tags                = local.tags

  record {
    value = azurerm_container_app.app.custom_domain_verification_id
  }
}
