#!/usr/bin/env bash
# Scripted demo: baseline -> drift -> exception -> enforce -> audit -> expire exception -> enforce.
set -euo pipefail
cd "$(dirname "$0")/.."
source config.env
A="snow sql -c $SNOWFLAKE_CONNECTION"
G="$A --role PRG_ADMIN_ROLE --warehouse PRG_WH --database PUBLIC_ROLE_GOV --schema CORE"
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

step "0. Demo objects (PRG_DEMO_WH is an approved, company-wide warehouse)"
$A -q "CREATE WAREHOUSE IF NOT EXISTS PRG_DEMO_WH WAREHOUSE_SIZE = XSMALL AUTO_SUSPEND = 60 INITIALLY_SUSPENDED = TRUE;
       GRANT USAGE ON WAREHOUSE PRG_DEMO_WH TO ROLE PUBLIC;" >/dev/null

step "1. Capture today's PUBLIC grants of $SELF_NAME as the fleet-wide baseline ('*') (first run only)"
$G -q "SELECT IFF((SELECT COUNT(*) FROM POLICY_VERSIONS) = 0,
              CAPTURE_BASELINE('$SELF_NAME', '*', CURRENT_USER(), 'initial approved state'),
              OBJECT_CONSTRUCT('policy_version', (SELECT MAX(policy_version) FROM POLICY_VERSIONS), 'note', 'baseline exists')) AS result"

step "2. Inject drift (what an over-eager admin might do)"
$A -q "
CREATE DATABASE IF NOT EXISTS PRG_DEMO_ROGUE_DB;
CREATE DATABASE IF NOT EXISTS PRG_DEMO_APPROVED_DB;
CREATE WAREHOUSE IF NOT EXISTS PRG_DEMO_WH WAREHOUSE_SIZE = XSMALL AUTO_SUSPEND = 60 INITIALLY_SUSPENDED = TRUE;
GRANT USAGE ON DATABASE PRG_DEMO_ROGUE_DB TO ROLE PUBLIC;
GRANT USAGE ON DATABASE PRG_DEMO_APPROVED_DB TO ROLE PUBLIC;
GRANT CREATE DATABASE ON ACCOUNT TO ROLE PUBLIC;
REVOKE USAGE ON WAREHOUSE PRG_DEMO_WH FROM ROLE PUBLIC;" >/dev/null
echo "added: USAGE on PRG_DEMO_ROGUE_DB, USAGE on PRG_DEMO_APPROVED_DB, CREATE DATABASE ON ACCOUNT"
echo "removed: USAGE on warehouse PRG_DEMO_WH (part of baseline)"

step "3. Approve a time-boxed exception for PRG_DEMO_APPROVED_DB"
$G -q "INSERT INTO POLICY_EXCEPTIONS (account_name, privilege, granted_on, object_name, justification, ticket,
         requested_by, approved_by, valid_to)
       VALUES ('*', 'USAGE', 'DATABASE', 'PRG_DEMO_APPROVED_DB', 'Company-wide reference data', 'SEC-1234',
               'data-team', 'security-officer', DATEADD(day, 30, CURRENT_TIMESTAMP()))" >/dev/null

step "4. Dry run: what would change?"
$G -q "SELECT RUN_ENFORCEMENT('DEMO', TRUE):accounts AS result"

step "5. Enforce (auto-remediate)"
$G -q "SELECT RUN_ENFORCEMENT('DEMO', FALSE):accounts AS result"

step "6. Audit trail of the last run"
$G -q "SELECT account_name, drift_type, privilege, granted_on, object_name, action, result, sql_executed
       FROM AUDIT_FINDINGS WHERE run_id = (SELECT run_id FROM AUDIT_RUNS ORDER BY started_at DESC LIMIT 1)
       ORDER BY account_name, drift_type"

step "7. Exception expires -> next run revokes it"
$G -q "UPDATE POLICY_EXCEPTIONS SET valid_to = CURRENT_TIMESTAMP() WHERE ticket = 'SEC-1234'" >/dev/null
$G -q "SELECT RUN_ENFORCEMENT('DEMO', FALSE):accounts AS result"

step "8. Verify PUBLIC is back to the approved state"
$G -q "SELECT RUN_ENFORCEMENT('DEMO-VERIFY', TRUE):accounts AS result"
$G -q "SELECT account_name, status, grants_observed, drift_found, remediated, ended_at FROM V_LATEST_ACCOUNT_STATUS"

step "9. Turn on continuous enforcement (every 15 min)"
$A -q "ALTER TASK PUBLIC_ROLE_GOV.CORE.ENFORCE_PUBLIC_ROLE RESUME" >/dev/null
echo "task ENFORCE_PUBLIC_ROLE resumed"
