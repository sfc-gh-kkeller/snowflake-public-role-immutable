"""SPCS service: HTTP + Snowflake service-function endpoints for the enforcer."""
from __future__ import annotations

import logging
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse
from pydantic import BaseModel

from enforcer import dashboard
from enforcer.run import capture_baseline, run_enforcement

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("enforcer")
app = FastAPI(title="PUBLIC role enforcer")
STATIC = Path(__file__).parent / "static"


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


# --- Dashboard (public endpoint: Snowflake authenticates, the service role grants access) -------

def _caller(request: Request) -> str:
    # Set by SPCS ingress for authenticated users.
    return request.headers.get("Sf-Context-Current-User", "unknown")


@app.get("/")
def root():
    return RedirectResponse("/ui")


@app.get("/ui")
def ui():
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})


@app.get("/api/overview")
def api_overview(request: Request):
    data = dashboard.overview()
    data["caller"] = _caller(request)
    return data


@app.get("/api/runs/{run_id}")
def api_run(run_id: str):
    if len(run_id) != 36:
        raise HTTPException(400, "bad run id")
    return dashboard.run_findings(run_id)


class UiRun(BaseModel):
    dry_run: bool = True


@app.post("/api/run")
def api_run_now(body: UiRun, request: Request):
    # CSRF guard: cross-site forms cannot send application/json without a CORS preflight (which we never allow).
    if not request.headers.get("content-type", "").startswith("application/json"):
        raise HTTPException(415, "application/json required")
    origin = request.headers.get("origin")
    if origin and origin.split("://", 1)[-1] != request.headers.get("host"):
        raise HTTPException(403, "cross-origin request")
    return run_enforcement(f"UI:{_caller(request)}", body.dry_run)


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
