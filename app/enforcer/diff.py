"""Normalise SHOW GRANTS output and compute drift against a desired state."""
from __future__ import annotations

from dataclasses import dataclass

# Account-level grants carry the account locator as name; normalise so one
# baseline row works for every account in the fleet.
ACCOUNT_NAME = "ACCOUNT"

# SHOW GRANTS granted_on value -> object keyword used in GRANT/REVOKE.
_OBJECT_KEYWORD = {
    "CORTEX_AGENT": "AGENT",
}

# Grants that cannot be revoked/granted with a simple statement.
_NOT_REMEDIABLE_PRIVS = {"OWNERSHIP"}


@dataclass(frozen=True, order=True)
class Grant:
    privilege: str
    granted_on: str
    object_name: str

    @classmethod
    def from_show_row(cls, row: dict) -> "Grant":
        r = {k.lower(): v for k, v in row.items()}
        granted_on = str(r["granted_on"]).upper()
        name = ACCOUNT_NAME if granted_on == "ACCOUNT" else str(r["name"])
        return cls(str(r["privilege"]).upper(), granted_on, name)


@dataclass
class Drift:
    drift_type: str  # EXTRA | MISSING
    grant: Grant


def compute_drift(actual: set[Grant], desired: set[Grant]) -> list[Drift]:
    extra = [Drift("EXTRA", g) for g in sorted(actual - desired)]
    missing = [Drift("MISSING", g) for g in sorted(desired - actual)]
    return extra + missing


def remediation_sql(d: Drift) -> str | None:
    """SQL that moves the account back to the desired state, or None if unsupported."""
    g = d.grant
    if g.privilege in _NOT_REMEDIABLE_PRIVS:
        return None
    verb, prep = ("REVOKE", "FROM") if d.drift_type == "EXTRA" else ("GRANT", "TO")
    if g.granted_on == "ACCOUNT":
        return f"{verb} {g.privilege} ON ACCOUNT {prep} ROLE PUBLIC"
    if g.granted_on == "ROLE" and g.privilege == "USAGE":
        return f"{verb} ROLE {g.object_name} {prep} ROLE PUBLIC"
    if g.granted_on == "DATABASE_ROLE" and g.privilege == "USAGE":
        return f"{verb} DATABASE ROLE {g.object_name} {prep} ROLE PUBLIC"
    if g.granted_on == "APPLICATION_ROLE" and g.privilege == "USAGE":
        return f"{verb} APPLICATION ROLE {g.object_name} {prep} ROLE PUBLIC"
    keyword = _OBJECT_KEYWORD.get(g.granted_on, g.granted_on.replace("_", " "))
    return f"{verb} {g.privilege} ON {keyword} {g.object_name} {prep} ROLE PUBLIC"
