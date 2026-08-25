resource "cloudflare_zero_trust_access_application" "shady_link_admin" {
  zone_id = var.zone_id
  name    = var.application_name
  type    = "self_hosted"
  domain  = "${var.creator_hostname}/api/admin"

  destinations = [{
    type = "public"
    uri  = "${var.creator_hostname}/api/admin/*"
  }]

  allowed_idps              = var.allowed_idp_ids
  auto_redirect_to_identity = length(var.allowed_idp_ids) == 1
  app_launcher_visible      = false
  session_duration          = "1h"
  # This application is administered with non-browser clients such as cloudflared and curl.
  enable_binding_cookie      = false
  http_only_cookie_attribute = true
  same_site_cookie_attribute = "strict"
  path_cookie_attribute      = true
  allow_iframe               = false
  options_preflight_bypass   = false

  policies = [{
    name       = "Allow named administrators"
    decision   = "allow"
    precedence = 1
    include = [for email in var.admin_emails : {
      email = { email = email }
    }]
  }]
}
