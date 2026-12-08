"""Fleet helper: key generation, target registration and SPCS spec rendering.

  python scripts/fleet.py keygen NAME
  python scripts/fleet.py register-self NAME
  python scripts/fleet.py register-remote NAME --identifier ORG-ACCT --url org-acct.snowflakecomputing.com [--dry-run]
  python scripts/fleet.py render-spec > build/enforcer.yaml
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import snowflake.connector
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parents[1]
KEYS = ROOT / ".keys"


def conn(role="PRG_ADMIN_ROLE"):
    return snowflake.connector.connect(
        connection_name=os.environ.get("SNOWFLAKE_CONNECTION", "default"),
        role=role, warehouse="PRG_WH", database="PUBLIC_ROLE_GOV", schema="CORE")


def keygen(name: str):
    KEYS.mkdir(exist_ok=True, mode=0o700)
    priv_path = KEYS / f"{name.lower()}.p8"
    if not priv_path.exists():
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        priv_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
        priv_path.chmod(0o600)
    key = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    pub = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    body = "".join(l for l in pub.splitlines() if "-----" not in l)
    (KEYS / f"{name.lower()}.pub").write_text(body)
    print(body)


def _merge_target(c, name, mode, identifier=None, url=None, user=None, role=None, dry_run=False):
    c.cursor().execute(
        """MERGE INTO TARGET_ACCOUNTS t USING (SELECT %s n, %s m, %s i, %s u, %s us, %s r, %s d) s
           ON t.account_name = s.n
           WHEN MATCHED THEN UPDATE SET mode=s.m, account_identifier=s.i, account_url=s.u, username=s.us,
                                        role_name=s.r, dry_run=s.d
           WHEN NOT MATCHED THEN INSERT (account_name, mode, account_identifier, account_url, username, role_name, dry_run)
                                 VALUES (s.n, s.m, s.i, s.u, s.us, s.r, s.d)""",
        (name.upper(), mode, identifier, url, user, role, dry_run))


def register_self(name: str):
    with conn() as c:
        _merge_target(c, name, "SELF")
    print(f"registered SELF target {name.upper()}")


def register_remote(name, identifier, url, user, role, dry_run):
    pem = (KEYS / f"{name.lower()}.p8").read_text()
    secret = f"KEY_{name.upper()}"
    with conn() as c:
        cur = c.cursor()
        cur.execute(f"CREATE OR REPLACE SECRET {secret} TYPE = GENERIC_STRING SECRET_STRING = %s", (pem,))
        cur.execute(f"GRANT READ ON SECRET {secret} TO ROLE PRG_ENFORCER_ROLE")
        _merge_target(c, name, "REMOTE", identifier, url, user, role, dry_run)
    print(f"registered REMOTE target {name.upper()} -> {url} (secret {secret})")


def render_spec():
    with conn() as c:
        remotes = [r[0] for r in c.cursor().execute(
            "SELECT account_name FROM TARGET_ACCOUNTS WHERE mode = 'REMOTE' AND enabled ORDER BY 1")]
    lines = [
        "spec:",
        "  containers:",
        "  - name: enforcer",
        "    image: /public_role_gov/core/images/public-role-enforcer:latest",
        "    env:",
        "      ENFORCER_WAREHOUSE: PRG_WH",
        "      PRG_SECRETS_ROOT: /secrets",
        "    readinessProbe:",
        "      port: 8080",
        "      path: /health",
    ]
    if remotes:
        lines.append("    secrets:")
        for r in remotes:
            lines += [f"    - snowflakeSecret:",
                      f"        objectName: PUBLIC_ROLE_GOV.CORE.KEY_{r}",
                      f"      directoryPath: /secrets/{r.lower()}"]
    lines += ["  endpoints:", "  - name: api", "    port: 8080", "    public: false"]
    print("\n".join(lines))


def main(argv=None):
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen").add_argument("name")
    sub.add_parser("register-self").add_argument("name")
    rr = sub.add_parser("register-remote")
    rr.add_argument("name")
    rr.add_argument("--identifier", required=True, help="ORGNAME-ACCOUNTNAME")
    rr.add_argument("--url", required=True, help="orgname-accountname.snowflakecomputing.com")
    rr.add_argument("--user", default="PRG_ENFORCER_SVC")
    rr.add_argument("--role", default="PRG_TARGET_ENFORCER")
    rr.add_argument("--dry-run", action="store_true")
    sub.add_parser("render-spec")
    a = p.parse_args(argv)
    if a.cmd == "keygen":
        keygen(a.name)
    elif a.cmd == "register-self":
        register_self(a.name)
    elif a.cmd == "register-remote":
        register_remote(a.name, a.identifier, a.url, a.user, a.role, a.dry_run)
    else:
        render_spec()


if __name__ == "__main__":
    sys.exit(main())
