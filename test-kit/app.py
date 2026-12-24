from __future__ import annotations

from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from audit_engine import AuditEngine
from chaos_drill import ChaosDrill
from unified_report import generate_unified_report


BASE_DIR = Path(__file__).resolve().parent
DASHBOARD_PATH = BASE_DIR / "static" / "dashboard.html"
QUARANTINE_BASE_URL = "http://127.0.0.1:3001"

app = FastAPI(
    title="Revivor Afternoon Audit",
    description="Local, non-technical security and drift audit dashboard.",
)
engine = AuditEngine()
chaos_drill = ChaosDrill()


class AuditRequest(BaseModel):
    target_url: str


class UnifiedReportRequest(BaseModel):
    audit_run_id: str | None = None
    chaos_run_id: str | None = None
    firmware_verification: dict | None = None


@app.get("/", include_in_schema=False)
async def index() -> HTMLResponse:
    return HTMLResponse(content=DASHBOARD_PATH.read_text(encoding="utf-8"))


@app.get("/dashboard", include_in_schema=False)
async def dashboard() -> HTMLResponse:
    return HTMLResponse(content=DASHBOARD_PATH.read_text(encoding="utf-8"))

@app.get("/api/stack")
async def stack_status() -> dict:
    return await engine.query_stack_status()


@app.post("/api/unified-report")
async def unified_report(request: UnifiedReportRequest) -> dict[str, str]:
    audit = engine.get_status(request.audit_run_id) if request.audit_run_id else None
    drill = (
        chaos_drill.get_status(request.chaos_run_id) if request.chaos_run_id else None
    )
    return await generate_unified_report(
        engine, audit, drill, request.firmware_verification
    )


@app.post("/api/unified-report/technical.html", response_class=HTMLResponse)
async def technical_unified_report(request: UnifiedReportRequest) -> HTMLResponse:
    report = await unified_report(request)
    return HTMLResponse(
        content=report["technical_html"],
        headers={
            "Content-Disposition": "inline; filename=revivor_technical_compliance_report.html",
        },
    )


@app.get("/api/chaos-sinkhole/captures")
async def chaos_sinkhole_captures(limit: int = Query(default=20, ge=1, le=100)) -> dict:
    try:
        async with httpx.AsyncClient(timeout=2.0, trust_env=False) as client:
            response = await client.get(
                f"{QUARANTINE_BASE_URL}/api/captures", params={"limit": limit}
            )
            response.raise_for_status()
            payload = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(
            status_code=503, detail="Chaos sinkhole telemetry is unavailable"
        ) from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("captures"), list):
        raise HTTPException(
            status_code=502, detail="Chaos sinkhole returned invalid telemetry"
        )
    return payload


@app.post("/api/chaos-drill")
async def start_chaos_drill() -> dict:
    try:
        run_id = chaos_drill.start()
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"run_id": run_id}


@app.get("/api/chaos-drill/{run_id}")
async def chaos_drill_status(run_id: str) -> dict:
    status = chaos_drill.get_status(run_id)
    if status is None:
        raise HTTPException(status_code=404, detail="Chaos drill run not found")
    return status


@app.get("/api/chaos-drill/{run_id}/report.md")
async def chaos_drill_markdown_report(run_id: str) -> PlainTextResponse:
    report = chaos_drill.get_report(run_id, "markdown")
    if report is None:
        if chaos_drill.get_status(run_id) is None:
            raise HTTPException(status_code=404, detail="Chaos drill run not found")
        raise HTTPException(status_code=409, detail="Chaos drill report is not ready")
    return PlainTextResponse(
        report,
        headers={
            "Content-Disposition": "attachment; filename=revivor_chaos_drill_report.md",
        },
        media_type="text/markdown",
    )


@app.get("/api/chaos-drill/{run_id}/report.html", response_class=HTMLResponse)
async def chaos_drill_html_report(run_id: str) -> HTMLResponse:
    report = chaos_drill.get_report(run_id, "html")
    if report is None:
        if chaos_drill.get_status(run_id) is None:
            raise HTTPException(status_code=404, detail="Chaos drill run not found")
        raise HTTPException(status_code=409, detail="Chaos drill report is not ready")
    return HTMLResponse(
        report,
        headers={
            "Content-Disposition": "attachment; filename=revivor_chaos_drill_report.html",
        },
    )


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
