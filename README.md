# Immutable PUBLIC role across a Snowflake fleet

A reference demo that keeps the `PUBLIC` role of many Snowflake accounts pinned to an approved,
versioned state. Drift is detected, auto-remediated, and every check is written to an audit trail.

![Fleet overview: three accounts (AWS self, AWS remote, Azure remote) compliant, per-run drift vs. remediation, active policy v3](docs/img/01-overview.png)

<table>
<tr>
<td width="50%"><img src="docs/img/02-run-findings.png" alt="Findings of one run: rogue grants revoked, removed baseline grant re-granted, exception allowed"></td>
<td width="50%"><img src="docs/img/03-not-effective.png" alt="Silent no-op REVOKE caught and flagged NOT_EFFECTIVE with the grantor"></td>
</tr>
<tr>
<td><sub><b>Run findings and remediation log:</b> rogue grants revoked, a removed baseline grant re-granted, an approved exception left in place, each with the exact SQL and result.</sub></td>
<td><sub><b>Verified remediation:</b> an account-level <code>REVOKE</code> that Snowflake accepted but did not apply (the grantor was outside the enforcer's hierarchy) is flagged <code>NOT_EFFECTIVE</code> instead of reported as fixed.</sub></td>
</tr>
</table>

<sub>Screenshots are from a live run (an AWS orchestration account enforcing itself, a loopback remote and an Azure West Europe account). Account identifiers are redacted with <code>scripts/preview_dashboard.py</code>.</sub>

- **Policy** lives in an *orchestration* account (append-only, versioned tables).
- **Enforcer** is a small Python service on **Snowpark Container Services (SPCS)**.
  - The orchestration account itself (`SELF`) is checked through the service's own OAuth session.
  - Every other account (`REMOTE`) is checked through the **Snowflake SQL API** with key-pair JWT,
    over an External Access Integration that only allows the fleet's hostnames.
- **Exceptions** are explicit, approved, time-boxed grants - they expire automatically.
- **Audit**: one row per run, per account check and per finding (expected vs actual, grantor,
  exact SQL executed, result, timestamps).
- **Packaging**: [pixi](https://pixi.sh) for Python and OpenTofu, Docker for the image,
  OpenTofu modules for the target-side setup.

```
            Orchestration account                                    Fleet account(s)
 ┌───────────────────────────────────────────────┐          ┌──────────────────────────────┐
 │ TASK (every 15 min)                           │          │ PRG_ENFORCER_SVC (key-pair,  │
 │   └─ SELECT RUN_ENFORCEMENT('TASK', NULL)     │  SQL API │   network policy = SPCS IPs) │
 │        └─ service function ─► SPCS service ───┼─────────►│ PRG_TARGET_ENFORCER          │
 │              enforcer (FastAPI)               │  EAI     │   (MANAGE GRANTS)            │
 │                 │  SHOW GRANTS / REVOKE/GRANT │          │ ROLE PUBLIC                  │
 │                 ▼ (SELF, OAuth token)         │          └──────────────────────────────┘
 │ ROLE PUBLIC                                   │
 │ PUBLIC_ROLE_GOV.CORE                          │
 │   POLICY_VERSIONS / POLICY_BASELINE (append)  │
 │   POLICY_EXCEPTIONS (approved, expiring)      │
 │   TARGET_ACCOUNTS                             │
 │   AUDIT_RUNS / AUDIT_ACCOUNT_CHECKS /         │
 │   AUDIT_FINDINGS  (insert-only for enforcer)  │
 └───────────────────────────────────────────────┘
```

## How a run works

1. Load the latest policy version: the fleet-wide baseline (`account_name = '*'`), any
   account-specific rows, and the exceptions that are valid right now.
2. For each enabled target, run `SHOW GRANTS TO ROLE PUBLIC`. This is real-time;
   `ACCOUNT_USAGE.GRANTS_TO_ROLES` can lag by up to 2 hours.
3. Compare actual and desired grants:
   - **EXTRA** grants get `REVOKE ... FROM ROLE PUBLIC`.
   - **MISSING** grants get `GRANT ... TO ROLE PUBLIC`. Set `enforce_missing = FALSE` per account
     to only report them.
4. Read the grants again and verify that every change actually landed (see the grantor section
   below). A change that didn't take is recorded as `NOT_EFFECTIVE`.
5. Write `AUDIT_FINDINGS` rows, one `AUDIT_ACCOUNT_CHECKS` row per account and a summary in
   `AUDIT_RUNS`. A failure in one account does not stop the rest of the fleet.

Safety rails:
- If no policy has been captured yet, the run is forced to dry run.
- A circuit breaker (`PRG_MAX_REMEDIATIONS`, default 25) switches an account to report-only if
  the drift looks like a broken policy rather than a few rogue grants.
- `dry_run` can be set per run or per account.

## Repo layout

```
pixi.toml               env + tasks (test, deploy, demo, tofu-validate, fleet)
app/                    enforcer service (FastAPI)
  enforcer/diff.py        normalise SHOW GRANTS, compute drift, build REVOKE/GRANT SQL
  enforcer/policy.py      baseline + exceptions -> desired state
  enforcer/targets.py     LocalSession / LocalTarget (SPCS OAuth) and RemoteTarget (SQL API + JWT)
  enforcer/run.py         run orchestration, verification, audit, baseline capture
  enforcer/dashboard.py   dashboard queries
  static/index.html       dashboard (no external JS)
  main.py                 /run, /health, /ui, /api/*, service-function endpoints
Dockerfile              pixi-based image
sql/01_orchestration.sql  roles, warehouse, compute pool, DB, tables, views, image repo
sql/02_target.sql         per fleet account: enforcer role, service user, network policy
sql/03_service.sql        network rule, EAI, service, service functions, task
tofu/orchestration        OpenTofu for the orchestration control plane
tofu/target               OpenTofu for each fleet account (role, service user, network policy)
scripts/deploy.sh         end-to-end deploy
scripts/demo.sh           scripted demo
scripts/fleet.py          keygen, register targets, render the SPCS spec
tests/                    unit tests
```

## Quick start

Prerequisites: pixi, Snowflake CLI (`snow`), Docker (Rancher/Docker Desktop), ACCOUNTADMIN on the
orchestration account and on each fleet account.

```bash
cp config.env.example config.env      # set connections, fleet accounts
pixi install
pixi run test
pixi run deploy                       # roles, tables, keys, target users, image, service, task
pixi run demo                         # baseline -> drift -> exception -> enforce -> audit
```

`REMOTE_TARGETS` in `config.env` lists fleet accounts as
`NAME|ORGNAME-ACCOUNTNAME|orgname-accountname.snowflakecomputing.com|snow_connection`.
For each one, `deploy.sh`:
- generates an RSA key pair (kept in `.keys/`, which is gitignored),
- runs `sql/02_target.sql` in that account,
- stores the private key as a Snowflake `SECRET`,
- mounts the secret into the service,
- adds the host to the egress network rule.

To demo with a single account, register the orchestration account a second time as a `REMOTE`
target (a loopback). That exercises exactly the same SQL API path a real second account would use.

The task is created **suspended**. The demo resumes it only after a baseline has been captured.

### OpenTofu instead of SQL for fleet accounts

```bash
cd tofu/target
pixi run tofu init
pixi run tofu apply -var 'enforcer_public_key=MIIBIjAN...' \
                    -var 'allowed_egress_cidrs=["<orchestration-egress-cidr>"]'
```

`allowed_egress_cidrs` is the output of `SELECT SYSTEM$GET_SNOWFLAKE_EGRESS_IP_RANGES();` in the
**orchestration** account.

## Operating it

```sql
USE SCHEMA PUBLIC_ROLE_GOV.CORE;

-- capture a new approved state (fleet-wide '*' or a single account)
SELECT CAPTURE_BASELINE('ORCHESTRATION', '*', CURRENT_USER(), 'Q4 approved state');

-- approve a time-boxed exception
INSERT INTO POLICY_EXCEPTIONS (account_name, privilege, granted_on, object_name,
                               justification, ticket, requested_by, approved_by, valid_to)
VALUES ('FLEET_A', 'USAGE', 'DATABASE', 'REF_DATA', 'Company-wide reference data',
        'SEC-1234', 'data-team', 'security-officer', DATEADD(day, 30, CURRENT_TIMESTAMP()));

-- on-demand run (NULL = use each account's dry_run setting)
SELECT RUN_ENFORCEMENT('MANUAL', TRUE);    -- dry run
SELECT RUN_ENFORCEMENT('MANUAL', FALSE);   -- enforce

-- audit
SELECT * FROM V_LATEST_ACCOUNT_STATUS;
SELECT * FROM V_REMEDIATIONS ORDER BY checked_at DESC;
SELECT * FROM AUDIT_RUNS ORDER BY started_at DESC;
```

`AUDIT_ACCOUNT_CHECKS.status` values:
- `OK`
- `REMEDIATED`
- `DRIFT_DRY_RUN`
- `BLOCKED` (no policy yet, or the circuit breaker tripped)
- `PARTIAL` (a change failed or was `NOT_EFFECTIVE`)
- `ERROR` (for example connection or auth problems)

## Dashboard

The same SPCS service serves a dashboard on its public endpoint (`/ui`). Snowflake handles
login, and only roles that hold the service role can open it:

```sql
GRANT SERVICE ROLE PUBLIC_ROLE_GOV.CORE.ENFORCER_SVC!ALL_ENDPOINTS_USAGE TO ROLE PRG_ADMIN_ROLE;
SHOW ENDPOINTS IN SERVICE PUBLIC_ROLE_GOV.CORE.ENFORCER_SVC;   -- ingress_url -> https://<url>/ui
```

It shows:
- fleet compliance KPIs and a per-account status card (mode, PUBLIC grant count, last drift/fixes,
  last error),
- a 30-day drift vs. remediation chart,
- the active policy version with grant counts per scope,
- exceptions (active and expired),
- recent runs, which you can click to see each finding,
- the remediation log with grantor, SQL and result.

**Dry run now** and **Enforce now** call `/api/run` and record the person who clicked as
`triggered_by = 'UI:<user>'`. The page is a single static file with no external scripts, and all
values are rendered as text. The run endpoint only accepts same-origin `application/json`
requests.

## Things learned building this

**Exceptions are per grant, not per user.** Every user and role inherits `PUBLIC`, and it
cannot be revoked from anyone. "User X may have more" therefore cannot be expressed on `PUBLIC`.
Two options:
- approve a specific grant on `PUBLIC` for an account, with an owner, ticket and expiry
  (`POLICY_EXCEPTIONS`), or
- give that user's access through a dedicated role, which keeps it out of `PUBLIC` entirely.

**Grantor hierarchy for account-level privileges.**
- `REVOKE <priv> ON ACCOUNT FROM ROLE PUBLIC` only removes grants whose grantor (`granted_by` in
  `SHOW GRANTS`) is the active role or a role below it. Grants made by other grantors are left in
  place, and the statement still *succeeds* ("0 objects affected. Some requested grants were
  unchanged").
- In testing, a role with `MANAGE GRANTS` alone did not remove an account-level grant made by
  `SYSADMIN`. Object-level grants (databases, warehouses, ...) were removed fine.
- The enforcer therefore re-reads grants after remediating, flags anything that didn't change as
  `NOT_EFFECTIVE`, and records `granted_by`.
- To remediate these grants automatically, the roles that commonly grant them can be added to
  the enforcer role (`GRANTOR_ROLES` in `config.env`, or the `grantor_roles` variable in
  OpenTofu). This widens what the enforcer can do, so it is off by default. An alternative is to
  leave them reported and have a human with the right role act on them.

**Some system grants cannot be changed.** For example, the `SNOWFLAKE.*` database roles granted
to `PUBLIC` cannot be revoked ("Unsupported feature"). Capturing the current state as the
baseline keeps them in the approved set, so they never show up as drift.

**Network policies apply to the SQL API path.**
- An account-level network policy in a fleet account also blocks the enforcer's calls from SPCS.
- A user-level network policy on `PRG_ENFORCER_SVC` allows only the orchestration account's SPCS
  egress ranges. It overrides the account-level policy for that user and is created by
  `02_target.sql` / `tofu/target`.

**Adding a fleet account means a service update.** SPCS mounts secrets from the service spec, so
`deploy.sh` re-renders the spec and runs `ALTER SERVICE`. It is idempotent.

**Cross-cloud works the same way.** This was tested with an AWS orchestration account enforcing
an Azure (West Europe) account over the SQL API. Only the hostname in the egress rule and the
key secret differ.

**Split the baseline before you enforce a new account.**
- Accounts rarely share an identical PUBLIC state. For example, the Azure test account had
  `SAMPLE_DATA` share grants and lacked AWS-only databases, which showed up as 101 drift items in
  the first dry run. The circuit breaker would have blocked a remediation run anyway.
- One practical pattern:
  1. Onboard a new account with `dry_run = TRUE`.
  2. Then write a new policy version with the grants shared by every account under `'*'` and
     the differences under each `account_name`.
- `CAPTURE_BASELINE('<ACCOUNT>', '<ACCOUNT>', ...)` captures one account's grants as rows for
  that account only.

**Grants on shared (imported) databases** cannot be revoked object by object; PUBLIC keeps them
through the share. Keeping them in the account baseline avoids noise.

## Hardening options for the PUBLIC role

Ideas to consider alongside (or instead of) a reconciler like this:

- **Prevent rather than repair.**
  - Use `WITH MANAGED ACCESS` schemas, so object owners cannot grant to `PUBLIC` themselves;
    only the schema owner or `MANAGE GRANTS` can.
  - Keep `MANAGE GRANTS` and ACCOUNTADMIN/SECURITYADMIN membership very small.
- **Detect between runs.** An alert on `QUERY_HISTORY` / `ACCESS_HISTORY` for
  `GRANT ... TO ROLE PUBLIC` could trigger `RUN_ENFORCEMENT` immediately instead of waiting for
  the schedule. Keep in mind that ACCOUNT_USAGE views have latency.
- **Keep `PUBLIC` minimal.** A small baseline (default system grants plus a few explicitly
  approved, company-wide objects) is easier to reason about than a large captured one. Review
  the first captured baseline before trusting it.
- **Protect the enforcer itself.**
  - Key-pair-only `TYPE = SERVICE` user with a user-level network policy.
  - Key rotation (`RSA_PUBLIC_KEY_2`).
  - The orchestration roles under SECURITYADMIN rather than SYSADMIN.
  - The audit tables insert-only for the service role; `AUDIT_RUNS` additionally allows UPDATE
    to close the run row.
- **Policy as code.** Changes to the baseline and exceptions could go through pull requests:
  for example, a CI job that calls `CAPTURE_BASELINE` or inserts baseline rows, with approvers
  recorded in the exception rows.
- **Watch the watcher.**
  - Alert on runs with status `ERROR`, `PARTIAL` or `BLOCKED`, and on accounts not checked in
    the last N minutes (`V_LATEST_ACCOUNT_STATUS`).
  - Monitor changes to the enforcer's own grants. With `MANAGE GRANTS` it could grant itself
    more.
- **Replicate the audit.** The audit tables could be replicated or shared to a separate security
  account or SIEM, so the people being audited can't change the evidence.

## Clean up

```sql
USE ROLE ACCOUNTADMIN;
DROP TASK IF EXISTS PUBLIC_ROLE_GOV.CORE.ENFORCE_PUBLIC_ROLE;
DROP SERVICE IF EXISTS PUBLIC_ROLE_GOV.CORE.ENFORCER_SVC;
DROP COMPUTE POOL IF EXISTS PRG_POOL;
DROP INTEGRATION IF EXISTS PRG_FLEET_EAI;
DROP DATABASE IF EXISTS PUBLIC_ROLE_GOV;
DROP WAREHOUSE IF EXISTS PRG_WH;
DROP ROLE IF EXISTS PRG_ENFORCER_ROLE; DROP ROLE IF EXISTS PRG_ADMIN_ROLE;
-- per fleet account
DROP USER IF EXISTS PRG_ENFORCER_SVC; DROP NETWORK POLICY IF EXISTS PRG_ENFORCER_NP;
DROP DATABASE IF EXISTS PRG_TARGET_ADMIN; DROP ROLE IF EXISTS PRG_TARGET_ENFORCER;
```

## Disclaimer

This is a demo / reference implementation, not a supported Snowflake product. Test in
non-production accounts first. An enforcer with `MANAGE GRANTS` that auto-remediates can remove
access people rely on if the baseline is wrong.

## License

Apache 2.0
