"""Connections to the orchestration account (local) and fleet accounts (SQL API)."""
from __future__ import annotations

import base64
import hashlib
import os
import time
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import requests
import snowflake.connector
from cryptography.hazmat.primitives import serialization
from snowflake.connector import DictCursor

SPCS_TOKEN = "/snowflake/session/token"


class LocalSession:
    """Orchestration-account session: SPCS OAuth token inside a service, snow CLI connection locally."""

    def __init__(self):
        if os.path.exists(SPCS_TOKEN):
            self.conn = snowflake.connector.connect(
                host=os.environ["SNOWFLAKE_HOST"],
                account=os.environ["SNOWFLAKE_ACCOUNT"],
                authenticator="oauth",
                token=open(SPCS_TOKEN).read(),
                warehouse=os.environ.get("ENFORCER_WAREHOUSE"),
                database=os.environ.get("SNOWFLAKE_DATABASE"),
                schema=os.environ.get("SNOWFLAKE_SCHEMA"),
                client_session_keep_alive=True,
            )
        else:
            self.conn = snowflake.connector.connect(
                connection_name=os.environ.get("SNOWFLAKE_CONNECTION", "default"),
                warehouse=os.environ.get("ENFORCER_WAREHOUSE", "PRG_WH"),
                database="PUBLIC_ROLE_GOV",
                schema="CORE",
            )

    def query(self, sql: str, params=None) -> list[dict]:
        with self.conn.cursor(DictCursor) as cur:
            cur.execute(sql, params)
            try:
                return cur.fetchall()
            except snowflake.connector.errors.ProgrammingError:
                return []

    def executemany(self, sql: str, rows: list[tuple]):
        if rows:
            with self.conn.cursor() as cur:
                cur.executemany(sql, rows)

    def close(self):
        self.conn.close()


class LocalTarget:
    """The orchestration account itself, checked through the local session."""

    def __init__(self, session: LocalSession):
        self.session = session

    def execute(self, sql: str) -> list[dict]:
        return [{k.lower(): v for k, v in r.items()} for r in self.session.query(sql)]


class RemoteTarget:
    """A fleet account reached through the Snowflake SQL API with key-pair JWT auth."""

    def __init__(self, account_url: str, account_identifier: str, user: str, private_key_pem: str,
                 role: str | None = None, timeout: int = 60):
        self.base = f"https://{account_url}/api/v2/statements"
        self.account = account_identifier.upper().replace(".", "-")
        self.user = user.upper()
        self.role = role
        self.timeout = timeout
        self.key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)

    def _jwt(self) -> str:
        pub = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(pub).digest()).decode()
        now = datetime.now(timezone.utc)
        qualified = f"{self.account}.{self.user}"
        return jwt.encode(
            {"iss": f"{qualified}.{fp}", "sub": qualified, "iat": now, "exp": now + timedelta(minutes=59)},
            self.key,
            algorithm="RS256",
        )

    def _headers(self) -> dict:
        return {
            "Authorization": f"Bearer {self._jwt()}",
            "X-Snowflake-Authorization-Token-Type": "KEYPAIR_JWT",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "public-role-enforcer/0.1",
        }

    def execute(self, sql: str) -> list[dict]:
        body = {"statement": sql, "timeout": self.timeout}
        if self.role:
            body["role"] = self.role
        r = requests.post(self.base, params={"requestId": str(uuid.uuid4())}, json=body,
                          headers=self._headers(), timeout=self.timeout + 10)
        while r.status_code == 202:  # still running: poll the statement handle
            time.sleep(1)
            r = requests.get(f"{self.base}/{r.json()['statementHandle']}", headers=self._headers(),
                             timeout=self.timeout + 10)
        if r.status_code != 200:
            raise RuntimeError(f"SQL API {r.status_code}: {r.text[:500]}")
        payload = r.json()
        cols = [c["name"].lower() for c in payload.get("resultSetMetaData", {}).get("rowType", [])]
        rows = list(payload.get("data") or [])
        # Multi-partition results
        handle = payload.get("statementHandle")
        for p in range(1, len(payload.get("resultSetMetaData", {}).get("partitionInfo", []))):
            pr = requests.get(f"{self.base}/{handle}", params={"partition": p}, headers=self._headers(),
                              timeout=self.timeout + 10)
            pr.raise_for_status()
            rows.extend(pr.json().get("data") or [])
        return [dict(zip(cols, row)) for row in rows]
