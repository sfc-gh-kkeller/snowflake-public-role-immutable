"""SPCS service: HTTP + Snowflake service-function endpoints for the enforcer."""
from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from pydantic import BaseModel

from enforcer.run import capture_baseline, run_enforcement

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("enforcer")
app = FastAPI(title="PUBLIC role enforcer")


class RunRequest(BaseModel):
    triggered_by: str = "API"
    dry_run: bool | None = None
    accounts: list[str] | None = None


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/run")
def run(req: RunRequest):
    return run_enforcement(req.triggered_by, req.dry_run, req.accounts)


# --- Service functions: body is {"data": [[row_idx, arg1, ...], ...]} --------------------------

@app.post("/fn/run")
async def fn_run(request: Request):
    out = []
    for row in (await request.json())["data"]:
        idx, triggered_by, dry_run = (row + [None] * 3)[:3]
        try:
            res = run_enforcement(triggered_by or "SQL", dry_run)
        except Exception as e:
            log.exception("run failed")
            res = {"status": "ERROR", "error": str(e)}
        log.info("run result %s", res)
        out.append([idx, res])
    return {"data": out}


@app.post("/fn/capture")
async def fn_capture(request: Request):
    out = []
    for row in (await request.json())["data"]:
        idx, account, scope, created_by, comment = (row + [None] * 5)[:5]
        try:
            res = capture_baseline(account, created_by or "SQL", comment or "", scope)
        except Exception as e:
            log.exception("capture failed")
            res = {"status": "ERROR", "error": str(e)}
        out.append([idx, res])
    return {"data": out}
