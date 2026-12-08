"""One enforcement run across the fleet, fully audited."""
from __future__ import annotations

import json
import os
import traceback
import uuid
from datetime import datetime, timezone

from .diff import Drift, Grant, compute_drift, remediation_sql
from .policy import load_policy
from .targets import LocalSession, LocalTarget, RemoteTarget

SECRETS_ROOT = os.environ.get("PRG_SECRETS_ROOT", "/secrets")
# Circuit breaker: a drift this large usually means a broken policy, not an attack. Report, don't act.
MAX_REMEDIATIONS = int(os.environ.get("PRG_MAX_REMEDIATIONS", "25"))


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _private_key(account_name: str) -> str:
    for p in (f"{SECRETS_ROOT}/{account_name.lower()}/secret_string",
              f"{SECRETS_ROOT}/{account_name.lower()}.p8"):
        if os.path.exists(p):
            return open(p).read()
    raise FileNotFoundError(f"no private key mounted for {account_name} under {SECRETS_ROOT}")


def _target(session: LocalSession, t: dict):
    if t["MODE"] == "SELF":
        return LocalTarget(session)
    return RemoteTarget(t["ACCOUNT_URL"], t["ACCOUNT_IDENTIFIER"], t["USERNAME"],
                        _private_key(t["ACCOUNT_NAME"]), role=t.get("ROLE_NAME"))


def check_account(session: LocalSession, policy, t: dict, run_id: str, dry_run_override: bool | None):
    account = t["ACCOUNT_NAME"].upper()
    dry_run = t["DRY_RUN"] if dry_run_override is None else dry_run_override
    breaker = None
    if policy.version == 0:
        dry_run, breaker = True, "no policy captured yet - forced dry run"
    started = _now()
    findings, remediated, status, error, observed, grantors = [], 0, "OK", None, None, {}
    try:
        target = _target(session, t)
        rows = target.execute("SHOW GRANTS TO ROLE PUBLIC")
        grantors = {Grant.from_show_row(r): r.get("granted_by") for r in rows}
        actual = set(grantors)
        observed = len(actual)
        exceptions = policy.exceptions_for(account)
        desired = policy.baseline_for(account) | set(exceptions)
        drifts = compute_drift(actual, desired)
        actionable = [d for d in drifts if d.drift_type == "EXTRA" or t["ENFORCE_MISSING"]]
        if not dry_run and len(actionable) > MAX_REMEDIATIONS:
            dry_run, breaker = True, f"circuit breaker: {len(actionable)} changes > {MAX_REMEDIATIONS}"
        for d in drifts:
            if d.drift_type == "MISSING" and not t["ENFORCE_MISSING"]:
                findings.append((d, None, "REPORT_ONLY", None, "OK", None))
                continue
            sql = remediation_sql(d)
            if sql is None:
                findings.append((d, None, "UNSUPPORTED", None, "MANUAL", "no automatic remediation"))
            elif dry_run:
                findings.append((d, None, "DRY_RUN", sql, "SKIPPED", None))
            else:
                try:
                    target.execute(sql)
                    findings.append((d, None, "REVOKE" if d.drift_type == "EXTRA" else "GRANT", sql, "SUCCESS", None))
                except Exception as e:  # keep going, record failure
                    findings.append((d, None, "REVOKE" if d.drift_type == "EXTRA" else "GRANT", sql, "FAILED", str(e)[:4000]))
        # REVOKE succeeds silently when the active role is not in the grantor's hierarchy
        # (account-level privileges), so re-read and verify every change actually landed.
        if any(f[4] == "SUCCESS" for f in findings):
            after = {Grant.from_show_row(r) for r in target.execute("SHOW GRANTS TO ROLE PUBLIC")}
            for i, (d, exc, action, sql, res, err) in enumerate(findings):
                if res != "SUCCESS":
                    continue
                still_wrong = (d.grant in after) if d.drift_type == "EXTRA" else (d.grant not in after)
                if still_wrong:
                    findings[i] = (d, exc, action, sql, "NOT_EFFECTIVE",
                                   f"statement ran but grant is unchanged; grantor {grantors.get(d.grant)} is not "
                                   f"in the enforcer role hierarchy (see GRANTOR_ROLES in README)")
                else:
                    remediated += 1
        # Exception-covered grants are logged for transparency, not remediated.
        for g, exc_id in exceptions.items():
            if g in actual:
                findings.append((Drift("EXCEPTION", g), exc_id, "ALLOWED_BY_EXCEPTION", None, "OK", None))
        drift = sum(1 for f in findings if f[0].drift_type in ("EXTRA", "MISSING"))
        if any(f[4] in ("FAILED", "NOT_EFFECTIVE") for f in findings):
            status = "PARTIAL"
        elif drift and dry_run:
            status = "BLOCKED" if breaker else "DRIFT_DRY_RUN"
        elif drift:
            status = "REMEDIATED"
        error = breaker
    except Exception as e:
        status, error, drift = "ERROR", (str(e) + "\n" + traceback.format_exc())[:8000], 0

    ts = _now()
    session.executemany(
        """INSERT INTO AUDIT_FINDINGS (run_id, account_name, checked_at, drift_type, privilege, granted_on,
           object_name, granted_by, exception_id, action, sql_executed, result, error, remediated_at)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        [(run_id, account, ts, d.drift_type, d.grant.privilege, d.grant.granted_on, d.grant.object_name,
          grantors.get(d.grant), exc, action, sql, res, err, ts if res == "SUCCESS" else None)
         for d, exc, action, sql, res, err in findings],
    )
    session.query(
        """INSERT INTO AUDIT_ACCOUNT_CHECKS (run_id, account_name, mode, dry_run, started_at, ended_at,
           grants_observed, drift_found, remediated, status, error)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (run_id, account, t["MODE"], dry_run, started, _now(), observed, drift, remediated, status, error),
    )
    return {"account": account, "status": status, "drift": drift, "remediated": remediated,
            "observed": observed, "error": error and error.splitlines()[0]}


def run_enforcement(triggered_by: str = "MANUAL", dry_run: bool | None = None,
                    accounts: list[str] | None = None, session: LocalSession | None = None) -> dict:
    own = session is None
    session = session or LocalSession()
    run_id = str(uuid.uuid4())
    try:
        policy = load_policy(session)
        session.query(
            """INSERT INTO AUDIT_RUNS (run_id, started_at, triggered_by, policy_version, status)
               VALUES (%s,%s,%s,%s,'RUNNING')""", (run_id, _now(), triggered_by, policy.version))
        targets = session.query("SELECT * FROM TARGET_ACCOUNTS WHERE enabled ORDER BY account_name")
        if accounts:
            wanted = {a.upper() for a in accounts}
            targets = [t for t in targets if t["ACCOUNT_NAME"].upper() in wanted]
        results = [check_account(session, policy, t, run_id, dry_run) for t in targets]
        # Run status = worst account status, so PARTIAL/BLOCKED never hide behind an "OK" run.
        severity = ["OK", "REMEDIATED", "DRIFT_DRY_RUN", "BLOCKED", "PARTIAL", "ERROR"]
        worst = max((r["status"] for r in results), key=severity.index, default="OK")
        status = worst if worst in ("ERROR", "PARTIAL", "BLOCKED") else "OK"
        session.query(
            """UPDATE AUDIT_RUNS SET ended_at=%s, accounts_checked=%s, drift_found=%s, remediated=%s,
               status=%s, summary=PARSE_JSON(%s) WHERE run_id=%s""",
            (_now(), len(results), sum(r["drift"] for r in results), sum(r["remediated"] for r in results),
             status, json.dumps(results), run_id))
        return {"run_id": run_id, "policy_version": policy.version, "status": status, "accounts": results}
    finally:
        if own:
            session.close()


def capture_baseline(account: str, created_by: str, comment: str = "", scope: str | None = None,
                     session: LocalSession | None = None) -> dict:
    """Snapshot an account's current PUBLIC grants into a new, active policy version.

    scope: '*' stores the snapshot as the fleet-wide baseline, otherwise as account-specific rows.
    """
    own = session is None
    session = session or LocalSession()
    try:
        account = account.upper()
        scope = (scope or account).upper()
        t = session.query("SELECT * FROM TARGET_ACCOUNTS WHERE account_name = %s", (account,))
        if not t:
            raise ValueError(f"unknown account {account}")
        grants = sorted({Grant.from_show_row(r) for r in _target(session, t[0]).execute("SHOW GRANTS TO ROLE PUBLIC")})
        prev = load_policy(session).version
        new = prev + 1
        session.query("INSERT INTO POLICY_VERSIONS (policy_version, created_by, comment) VALUES (%s,%s,%s)",
                      (new, created_by, comment or f"captured from {account} as scope {scope}"))
        # carry forward everything except the scope being replaced
        session.query(
            """INSERT INTO POLICY_BASELINE (policy_version, account_name, privilege, granted_on, object_name, created_by)
               SELECT %s, account_name, privilege, granted_on, object_name, created_by
               FROM POLICY_BASELINE WHERE policy_version = %s AND account_name <> %s""", (new, prev, scope))
        session.executemany(
            """INSERT INTO POLICY_BASELINE (policy_version, account_name, privilege, granted_on, object_name, created_by)
               VALUES (%s,%s,%s,%s,%s,%s)""",
            [(new, scope, g.privilege, g.granted_on, g.object_name, created_by) for g in grants])
        return {"policy_version": new, "scope": scope, "grants": len(grants)}
    finally:
        if own:
            session.close()
