"""Read-only dashboard queries against the governance tables."""
from __future__ import annotations

from .targets import LocalSession


def _q(sql: str, params=None) -> list[dict]:
    s = LocalSession()
    try:
        return [{k.lower(): v for k, v in r.items()} for r in s.query(sql, params)]
    finally:
        s.close()


def overview() -> dict:
    s = LocalSession()
    try:
        q = lambda sql, p=None: [{k.lower(): v for k, v in r.items()} for r in s.query(sql, p)]
        return {
            "accounts": q("""SELECT t.account_name, t.mode, t.enabled, t.dry_run, t.account_url,
                                    l.status, l.started_at, l.grants_observed, l.drift_found, l.remediated, l.error
                             FROM TARGET_ACCOUNTS t LEFT JOIN V_LATEST_ACCOUNT_STATUS l USING (account_name)
                             ORDER BY t.account_name"""),
            "policy": q("""WITH v AS (SELECT * FROM POLICY_VERSIONS ORDER BY policy_version DESC LIMIT 1),
                                s AS (SELECT account_name, COUNT(*) n FROM POLICY_BASELINE
                                      WHERE policy_version = (SELECT policy_version FROM v) GROUP BY 1)
                           SELECT v.policy_version, v.created_at, v.created_by, v.comment,
                                  (SELECT OBJECT_AGG(account_name, n::VARIANT) FROM s) AS scopes
                           FROM v"""),
            "exceptions": q("""SELECT exception_id, account_name, privilege, granted_on, object_name, justification,
                                      ticket, approved_by, valid_to,
                                      CURRENT_TIMESTAMP() BETWEEN valid_from
                                        AND COALESCE(valid_to, '9999-12-31'::TIMESTAMP_LTZ) AS active
                               FROM POLICY_EXCEPTIONS ORDER BY active DESC, valid_to DESC NULLS FIRST LIMIT 50"""),
            "trend": q("""SELECT DATE_TRUNC('day', started_at)::DATE AS day, COUNT(*) AS checks,
                                 SUM(drift_found) AS drift, SUM(remediated) AS remediated,
                                 COUNT_IF(status IN ('ERROR','PARTIAL','BLOCKED')) AS problems
                          FROM AUDIT_ACCOUNT_CHECKS WHERE started_at > DATEADD(day, -30, CURRENT_TIMESTAMP())
                          GROUP BY 1 ORDER BY 1"""),
            "runs": q("""SELECT run_id, started_at, ended_at, triggered_by, policy_version, accounts_checked,
                                drift_found, remediated, status
                         FROM AUDIT_RUNS ORDER BY started_at DESC LIMIT 25"""),
            "remediations": q("""SELECT checked_at, account_name, drift_type, privilege, granted_on, object_name,
                                        granted_by, action, result, sql_executed, error, triggered_by
                                 FROM V_REMEDIATIONS ORDER BY checked_at DESC LIMIT 100"""),
        }
    finally:
        s.close()


def run_findings(run_id: str) -> list[dict]:
    return _q("""SELECT account_name, drift_type, privilege, granted_on, object_name, granted_by, exception_id,
                        action, result, sql_executed, error
                 FROM AUDIT_FINDINGS WHERE run_id = %s ORDER BY account_name, drift_type""", (run_id,))
