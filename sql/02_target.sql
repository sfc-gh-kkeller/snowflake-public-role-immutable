-- Run in EVERY fleet (target) account as ACCOUNTADMIN, e.g.:
--   snow sql -c <target_conn> -f sql/02_target.sql -D "public_key=MIIBIjAN..." -D "egress_cidrs='<cidr>'"
-- egress_cidrs = SPCS egress ranges of the ORCHESTRATION account:
--   SELECT SYSTEM$GET_SNOWFLAKE_EGRESS_IP_RANGES();
-- Equivalent OpenTofu module: tofu/target
USE ROLE ACCOUNTADMIN;

CREATE ROLE IF NOT EXISTS PRG_TARGET_ENFORCER COMMENT = 'Used by the central PUBLIC-role enforcer via SQL API';
-- MANAGE GRANTS is required to revoke/grant on objects the role does not own.
GRANT MANAGE GRANTS ON ACCOUNT TO ROLE PRG_TARGET_ENFORCER;

CREATE USER IF NOT EXISTS PRG_ENFORCER_SVC
  TYPE = SERVICE
  DEFAULT_ROLE = PRG_TARGET_ENFORCER
  COMMENT = 'Key-pair only service user for the central PUBLIC-role enforcer';
ALTER USER PRG_ENFORCER_SVC SET RSA_PUBLIC_KEY = '<% public_key %>';
GRANT ROLE PRG_TARGET_ENFORCER TO USER PRG_ENFORCER_SVC;

-- The enforcer may only log in from the orchestration account's SPCS egress IPs.
-- A user-level policy overrides the account-level one for this user only.
CREATE DATABASE IF NOT EXISTS PRG_TARGET_ADMIN COMMENT = 'Governance objects for the PUBLIC-role enforcer';
CREATE NETWORK RULE IF NOT EXISTS PRG_TARGET_ADMIN.PUBLIC.PRG_ENFORCER_INGRESS
  MODE = INGRESS TYPE = IPV4 VALUE_LIST = (<% egress_cidrs %>);
ALTER NETWORK RULE PRG_TARGET_ADMIN.PUBLIC.PRG_ENFORCER_INGRESS SET VALUE_LIST = (<% egress_cidrs %>);
CREATE NETWORK POLICY IF NOT EXISTS PRG_ENFORCER_NP
  ALLOWED_NETWORK_RULE_LIST = ('PRG_TARGET_ADMIN.PUBLIC.PRG_ENFORCER_INGRESS')
  COMMENT = 'PUBLIC-role enforcer: orchestration SPCS egress only';
ALTER USER PRG_ENFORCER_SVC SET NETWORK_POLICY = PRG_ENFORCER_NP;
