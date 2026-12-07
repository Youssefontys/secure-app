# North Europe: the other EU regions refused new tenants, PostgreSQL B1ms or a log alert for this subscription.
variable "location" {
  type    = string
  default = "northeurope"
}

# The image by digest (ghcr.io/owner/repo@sha256:...), never latest (MIT-03); deploy_azure.py looks it up.
variable "app_image" {
  type = string
}

# Same major version as locally in compose.yaml.
variable "postgres_version" {
  type    = string
  default = "18"
}

# 0: the app sleeps when nobody uses it (no cost, but the first request is slow). Hacking week: 1.
variable "min_replicas" {
  type    = number
  default = 0
}

# Hackmode: only on hackweek during the hacking week.
variable "throttle_ip_mode" {
  type    = string
  default = "strict"

  validation {
    condition     = contains(["strict", "hackweek"], var.throttle_ip_mode)
    error_message = "Choose strict or hackweek."
  }
}

# Where the alerts go (alerts.tf); deploy_azure.py asks for it, so it is not in the public repo.
variable "alert_email" {
  type = string

  validation {
    condition     = can(regex("^[^@[:space:]]+@[^@[:space:]]+[.][A-Za-z]{2,}$", var.alert_email))
    error_message = "Give an email address, such as name@example.com."
  }
}

# Blue Teamers who get the same mails (MIT-37), asked by deploy_azure.py. Empty: only alert_email.
variable "blue_team_emails" {
  type    = list(string)
  default = []

  validation {
    condition     = alltrue([for e in var.blue_team_emails : can(regex("^[^@[:space:]]+@[^@[:space:]]+[.][A-Za-z]{2,}$", e))])
    error_message = "Give email addresses, such as name@example.com."
  }
}

# true: an identity for deploying from GitHub after an approval (deploy.tf, MIT-44). deploy_azure.py sets it.
variable "deploy_from_github" {
  type    = bool
  default = false
}

# How the OIDC token of a job names this repo (deploy.tf); deploy_azure.py reads it from GitHub.
variable "github_oidc_prefix" {
  type = string

  validation {
    condition     = can(regex("^repo:[A-Za-z0-9_.@-]+/[A-Za-z0-9_.@-]+$", var.github_oidc_prefix))
    error_message = "Give the start of the subject, such as repo:Youssefontys/secure-app."
  }
}

# The own domain (domain.tf): the zone, such as example.tech, and the name of the subdomain in it, such as notes.
# deploy_azure.py sets both; empty: only the address of Azure.
variable "dns_zone" {
  type    = string
  default = ""

  validation {
    condition     = var.dns_zone == "" || can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}$", var.dns_zone))
    error_message = "Give a domain in lower case, such as example.tech."
  }
}

variable "dns_name" {
  type    = string
  default = ""

  validation {
    condition     = var.dns_name == "" || can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.dns_name))
    error_message = "Give the name of the subdomain in lower case, such as notes."
  }
}

variable "throttle_pair_exempt_users" {
  type    = string
  default = ""
}

# Raising it makes new database passwords and a new session key (everyone logs out); then start the schema job.
variable "secret_version" {
  type    = number
  default = 1
}
