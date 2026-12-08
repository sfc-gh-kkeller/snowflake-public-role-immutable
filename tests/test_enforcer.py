import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))

from enforcer.diff import Drift, Grant, compute_drift, remediation_sql  # noqa: E402
from enforcer.policy import Policy  # noqa: E402


def g(p, o, n):
    return Grant(p, o, n)


def test_account_grants_normalised_across_accounts():
    a = Grant.from_show_row({"privilege": "use ai functions", "granted_on": "ACCOUNT", "name": "AB12345"})
    b = Grant.from_show_row({"PRIVILEGE": "USE AI FUNCTIONS", "GRANTED_ON": "ACCOUNT", "NAME": "XY12345"})
    assert a == b == g("USE AI FUNCTIONS", "ACCOUNT", "ACCOUNT")


def test_drift_extra_and_missing():
    actual = {g("USAGE", "DATABASE", "A"), g("USAGE", "DATABASE", "ROGUE")}
    desired = {g("USAGE", "DATABASE", "A"), g("USAGE", "WAREHOUSE", "WH")}
    d = compute_drift(actual, desired)
    assert [(x.drift_type, x.grant.object_name) for x in d] == [("EXTRA", "ROGUE"), ("MISSING", "WH")]


def test_remediation_sql():
    assert remediation_sql(Drift("EXTRA", g("USAGE", "DATABASE", "ROGUE"))) == \
        "REVOKE USAGE ON DATABASE ROGUE FROM ROLE PUBLIC"
    assert remediation_sql(Drift("MISSING", g("USAGE", "COMPUTE_POOL", "P"))) == \
        "GRANT USAGE ON COMPUTE POOL P TO ROLE PUBLIC"
    assert remediation_sql(Drift("EXTRA", g("USAGE", "ROLE", "R1"))) == "REVOKE ROLE R1 FROM ROLE PUBLIC"
    assert remediation_sql(Drift("EXTRA", g("USAGE", "DATABASE_ROLE", "SNOWFLAKE.X"))) == \
        "REVOKE DATABASE ROLE SNOWFLAKE.X FROM ROLE PUBLIC"
    assert remediation_sql(Drift("EXTRA", g("CREATE DATABASE", "ACCOUNT", "ACCOUNT"))) == \
        "REVOKE CREATE DATABASE ON ACCOUNT FROM ROLE PUBLIC"
    assert remediation_sql(Drift("EXTRA", g("OWNERSHIP", "TABLE", "T"))) is None


def test_policy_merges_fleet_account_and_exceptions():
    p = Policy(version=1,
               baseline={"*": {g("USAGE", "WAREHOUSE", "WH")}, "ACC1": {g("USAGE", "DATABASE", "D1")}},
               exceptions={"ACC1": {g("USAGE", "DATABASE", "TEMP"): "EXC-1"}})
    assert p.baseline_for("acc1") == {g("USAGE", "WAREHOUSE", "WH"), g("USAGE", "DATABASE", "D1")}
    assert p.baseline_for("ACC2") == {g("USAGE", "WAREHOUSE", "WH")}
    assert p.exceptions_for("ACC1") == {g("USAGE", "DATABASE", "TEMP"): "EXC-1"}
    assert p.exceptions_for("ACC2") == {}
