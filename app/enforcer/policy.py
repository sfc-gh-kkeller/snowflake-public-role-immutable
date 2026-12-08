"""Desired PUBLIC-role state = fleet baseline + account baseline + active exceptions."""
from __future__ import annotations

from dataclasses import dataclass, field

from .diff import Grant

FLEET = "*"


@dataclass
class Policy:
    version: int
    baseline: dict[str, set[Grant]] = field(default_factory=dict)  # account|* -> grants
    exceptions: dict[str, dict[Grant, str]] = field(default_factory=dict)  # account|* -> grant -> exception_id

    def baseline_for(self, account: str) -> set[Grant]:
        return self.baseline.get(FLEET, set()) | self.baseline.get(account.upper(), set())

    def exceptions_for(self, account: str) -> dict[Grant, str]:
        out = dict(self.exceptions.get(FLEET, {}))
        out.update(self.exceptions.get(account.upper(), {}))
        return out


def load_policy(db) -> Policy:
    """db: object with .query(sql, params=None) -> list[dict]."""
    # Policy is append-only: the latest version is the active one.
    rows = db.query("SELECT MAX(policy_version) AS v FROM POLICY_VERSIONS")
    version = rows[0]["V"] if rows and rows[0]["V"] is not None else 0
    policy = Policy(version=version)
    for r in db.query(
        "SELECT account_name, privilege, granted_on, object_name FROM POLICY_BASELINE WHERE policy_version = %s",
        (version,),
    ):
        policy.baseline.setdefault(r["ACCOUNT_NAME"].upper(), set()).add(
            Grant(r["PRIVILEGE"].upper(), r["GRANTED_ON"].upper(), r["OBJECT_NAME"])
        )
    for r in db.query(
        """SELECT exception_id, account_name, privilege, granted_on, object_name
           FROM POLICY_EXCEPTIONS
           WHERE CURRENT_TIMESTAMP() BETWEEN valid_from AND COALESCE(valid_to, '9999-12-31'::TIMESTAMP_LTZ)"""
    ):
        policy.exceptions.setdefault(r["ACCOUNT_NAME"].upper(), {})[
            Grant(r["PRIVILEGE"].upper(), r["GRANTED_ON"].upper(), r["OBJECT_NAME"])
        ] = r["EXCEPTION_ID"]
    return policy
