terraform {
  required_providers {
    snowflake = {
      source  = "snowflakedb/snowflake"
      version = ">= 2.0.0"
    }
  }
}

# Orchestration-account control plane (roles, warehouse, database, managed-access schema).
# Tables, image repository, compute pool, EAI and the service are in sql/01_orchestration.sql
# and sql/03_service.sql so the demo runs without preview provider features.
provider "snowflake" {
  role = "ACCOUNTADMIN"
}

variable "deployer_user" {
  type = string
}

resource "snowflake_account_role" "admin" {
  name    = "PRG_ADMIN_ROLE"
  comment = "Owns PUBLIC-role governance data and policy"
}

resource "snowflake_account_role" "enforcer" {
  name    = "PRG_ENFORCER_ROLE"
  comment = "Runs the PUBLIC-role enforcer SPCS service"
}

resource "snowflake_grant_account_role" "enforcer_to_admin" {
  role_name        = snowflake_account_role.enforcer.name
  parent_role_name = snowflake_account_role.admin.name
}

resource "snowflake_grant_account_role" "admin_to_securityadmin" {
  role_name        = snowflake_account_role.admin.name
  parent_role_name = "SECURITYADMIN"
}

# See README "grantor hierarchy": REVOKE ... ON ACCOUNT only removes grants whose grantor is in
# the enforcer's hierarchy. Empty by default - granting e.g. SYSADMIN widens the blast radius.
variable "grantor_roles" {
  type    = list(string)
  default = []
}

resource "snowflake_grant_account_role" "grantors" {
  for_each         = toset(var.grantor_roles)
  role_name        = each.value
  parent_role_name = snowflake_account_role.enforcer.name
}

resource "snowflake_grant_account_role" "admin_to_deployer" {
  role_name = snowflake_account_role.admin.name
  user_name = var.deployer_user
}

resource "snowflake_grant_privileges_to_account_role" "enforcer_account" {
  account_role_name = snowflake_account_role.enforcer.name
  on_account        = true
  privileges        = ["MANAGE GRANTS", "BIND SERVICE ENDPOINT", "EXECUTE TASK"]
}

resource "snowflake_warehouse" "prg" {
  name                = "PRG_WH"
  warehouse_size      = "XSMALL"
  auto_suspend        = 60
  initially_suspended = true
}

resource "snowflake_database" "gov" {
  name = "PUBLIC_ROLE_GOV"
}

resource "snowflake_schema" "core" {
  database            = snowflake_database.gov.name
  name                = "CORE"
  with_managed_access = true
}
