from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from audit_engine import AuditEngine


BASE_DIR = Path(__file__).resolve().parent
DASHBOARD_PATH = BASE_DIR / "static" / "dashboard.html"

app = FastAPI(
    title="Revivor Afternoon Audit",
    description="Local, non-technical security and drift audit dashboard.",
)
engine = AuditEngine()


class AuditRequest(BaseModel):
    target_url: str


@app.get("/", include_in_schema=False)
async def index() -> HTMLResponse:
    return HTMLResponse(content=DASHBOARD_PATH.read_text(encoding="utf-8"))


@app.get("/dashboard", include_in_schema=False)
async def dashboard() -> HTMLResponse:
    return HTMLResponse(content=DASHBOARD_PATH.read_text(encoding="utf-8"))

@app.get("/api/stack")
async def stack_status() -> dict:
    return await engine.query_stack_status()


@app.post("/api/audit")
async def start_audit(request: AuditRequest) -> dict:
    run_id = engine.start(request.target_url)
    return {"run_id": run_id}


@app.get("/api/audit/{run_id}")
async def audit_status(run_id: str) -> dict:
    status = engine.get_status(run_id)
    if status is None:
        raise HTTPException(status_code=404, detail="Audit run not found")
    return status


@app.get("/api/audit/{run_id}/report.md")
async def markdown_report(run_id: str) -> PlainTextResponse:
    status = engine.get_status(run_id)
    if status is None:
        raise HTTPException(status_code=404, detail="Audit run not found")
    reports = status.get("reports")
    if not reports:
        raise HTTPException(status_code=409, detail="Audit report is not ready")
    return PlainTextResponse(
        reports["markdown"],
        headers={
            "Content-Disposition": "attachment; filename=revivor_audit_report.md",
        },
        media_type="text/markdown",
    )


@app.get("/api/audit/{run_id}/report.html", response_class=HTMLResponse)
async def html_report(run_id: str) -> HTMLResponse:
    status = engine.get_status(run_id)
    if status is None:
        raise HTTPException(status_code=404, detail="Audit run not found")
    reports = status.get("reports")
    if not reports:
        raise HTTPException(status_code=409, detail="Audit report is not ready")
    return HTMLResponse(
        content=reports["html"],
        headers={
            "Content-Disposition": "attachment; filename=revivor_compliance_report.html",
        },
    )
