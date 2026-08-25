variable "zone_id" {
  description = "Cloudflare zone ID containing shady.link."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[0-9a-f]{32}$", var.zone_id))
    error_message = "zone_id must be a 32-character Cloudflare identifier."
  }
}

variable "application_name" {
  description = "Display name for this environment's Access application."
  type        = string

  validation {
    condition     = length(trimspace(var.application_name)) >= 3
    error_message = "application_name must contain at least three non-whitespace characters."
  }
}

variable "creator_hostname" {
  description = "Creator hostname protected by this Access application, without a scheme or path."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$", var.creator_hostname))
    error_message = "creator_hostname must be a lowercase DNS hostname without a scheme or path."
  }
}

variable "admin_emails" {
  description = "Exact identities permitted to administer the link service."
  type        = set(string)
  sensitive   = true

  validation {
    condition     = length(var.admin_emails) > 0 && alltrue([for email in var.admin_emails : can(regex("^[^@[:space:]]+@[^@[:space:]]+$", email))])
    error_message = "admin_emails must contain at least one syntactically valid email address."
  }
}

variable "allowed_idp_ids" {
  description = "Cloudflare Access identity provider IDs allowed for this application."
  type        = set(string)
  sensitive   = true

  validation {
    condition     = length(var.allowed_idp_ids) > 0 && alltrue([for id in var.allowed_idp_ids : can(regex("^[0-9a-f-]{32,36}$", id))])
    error_message = "allowed_idp_ids must contain at least one Cloudflare identity provider ID."
  }
}

variable "access_team_domain" {
  description = "Exact Cloudflare Access issuer, such as https://team-name.cloudflareaccess.com."
  type        = string

  validation {
    condition     = can(regex("^https://[a-z0-9-]+\\.cloudflareaccess\\.com$", var.access_team_domain))
    error_message = "access_team_domain must be an HTTPS cloudflareaccess.com team origin without a path."
  }
}
