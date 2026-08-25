output "access_audience" {
  description = "Set this non-secret value as ACCESS_AUD in the creator Worker."
  value       = cloudflare_zero_trust_access_application.shady_link_admin.aud
}

output "access_application_id" {
  description = "Access application identifier for inventory and import."
  value       = cloudflare_zero_trust_access_application.shady_link_admin.id
}

output "access_team_domain" {
  description = "Set this non-secret value as ACCESS_TEAM_DOMAIN in the creator Worker."
  value       = var.access_team_domain
}
