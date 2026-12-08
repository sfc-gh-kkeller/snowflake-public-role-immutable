"""Local preview of the dashboard with live data and account identifiers redacted (for screenshots/docs).

  SNOWFLAKE_CONNECTION=<conn> REDACT="REAL1=FAKE1,REAL2=FAKE2" pixi run python scripts/preview_dashboard.py
  -> http://127.0.0.1:8765/ui   (read-only: run buttons are disabled)
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.responses import FileResponse, Response

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))
from enforcer import dashboard  # noqa: E402

PAIRS = [p.split("=", 1) for p in os.environ.get("REDACT", "").split(",") if "=" in p]
HOST = re.compile(r"(?<![a-z0-9-])(?!myorg-)[a-z0-9-]+\.snowflakecomputing\.(com|app)", re.I)


def scrub(obj) -> Response:
    text = json.dumps(jsonable_encoder(obj))
    for real, fake in PAIRS:
        text = re.sub(re.escape(real), lambda m, f=fake: f.lower() if m.group(0).islower() else f, text, flags=re.I)
    # safety net for any host not covered by REDACT
    text = HOST.sub(lambda m: "account.snowflakecomputing." + m.group(1), text)
    return Response(text, media_type="application/json")


app = FastAPI()


@app.get("/ui")
def ui():
    return FileResponse(ROOT / "app" / "static" / "index.html")


@app.get("/api/overview")
def overview():
    d = dashboard.overview()
    d["caller"] = "SECURITY_ADMIN"
    return scrub(d)


@app.get("/api/runs/{run_id}")
def run(run_id: str):
    return scrub(dashboard.run_findings(run_id))


@app.post("/api/run")
def run_now():
    raise HTTPException(403, "preview is read-only")


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8765)
