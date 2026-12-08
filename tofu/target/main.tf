terraform {
  required_providers {
    snowflake = {
      source  = "snowflakedb/snowflake"
      version = ">= 2.0.0"
    }
  }
}

# One instance per fleet account (use workspaces or one root module per account).
# Auth: set SNOWFLAKE_ORGANIZATION_NAME / SNOWFLAKE_ACCOUNT_NAME / SNOWFLAKE_USER /
# SNOWFLAKE_AUTHENTICATOR / SNOWFLAKE_PRIVATE_KEY (or a profile) in the environment.
provider "snowflake" {
  role = "ACCOUNTADMIN"
}

variable "enforcer_public_key" {
  description = "Base64 body of the enforcer service user's RSA public key (no PEM header/footer)"
  type        = string
}

variable "allowed_egress_cidrs" {
  description = "Orchestration account SPCS egress CIDRs (SYSTEM$GET_SNOWFLAKE_EGRESS_IP_RANGES in the orchestration account)"
  type        = list(string)
}

resource "snowflake_database" "admin" {
  name    = "PRG_TARGET_ADMIN"
  comment = "Governance objects for the PUBLIC-role enforcer"
}

resource "snowflake_account_role" "enforcer" {
  name    = "PRG_TARGET_ENFORCER"
  comment = "Used by the central PUBLIC-role enforcer via SQL API"
}

resource "snowflake_grant_privileges_to_account_role" "manage_grants" {
  account_role_name = snowflake_account_role.enforcer.name
  on_account        = true
  privileges        = ["MANAGE GRANTS"]
}

resource "snowflake_network_rule" "enforcer_ingress" {
  name       = "PRG_ENFORCER_INGRESS"
  database   = snowflake_database.admin.name
  schema     = "PUBLIC"
  type       = "IPV4"
  mode       = "INGRESS"
  value_list = var.allowed_egress_cidrs
}

resource "snowflake_network_policy" "enforcer" {
  name                      = "PRG_ENFORCER_NP"
  allowed_network_rule_list = [snowflake_network_rule.enforcer_ingress.fully_qualified_name]
}

resource "snowflake_service_user" "enforcer" {
  name           = "PRG_ENFORCER_SVC"
  default_role   = snowflake_account_role.enforcer.name
  rsa_public_key = var.enforcer_public_key
  network_policy = snowflake_network_policy.enforcer.name
  comment        = "Key-pair only service user for the central PUBLIC-role enforcer"
}

resource "snowflake_grant_account_role" "enforcer_to_user" {
  role_name = snowflake_account_role.enforcer.name
  user_name = snowflake_service_user.enforcer.name
}

# See README "grantor hierarchy". Empty by default.
variable "grantor_roles" {
  type    = list(string)
  default = []
}

resource "snowflake_grant_account_role" "grantors" {
  for_each         = toset(var.grantor_roles)
  role_name        = each.value
  parent_role_name = snowflake_account_role.enforcer.name
}
