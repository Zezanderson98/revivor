from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

import httpx
from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from audit_engine import AuditEngine
from chaos_drill import ChaosDrill
from generate_manifest import build_manifest
from gauntlet import GauntletAlreadyRunning, run_gauntlet as execute_gauntlet
from report_signing import render_html_to_pdf, sign_pdf_bytes, verify_report_bytes
from unified_report import (
    BASELINE_URL,
    PROTECTED_URL,
    collect_stack_integrity,
    generate_unified_report,
    run_concurrency_benchmark,
)


BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
configured_manifest = Path(
    os.environ.get(
        "REVIVOR_INTEGRITY_MANIFEST",
        str(PROJECT_ROOT / "integrity_manifest.json"),
    )
)
INTEGRITY_MANIFEST_PATH = (
    configured_manifest
    if configured_manifest.is_absolute()
    else PROJECT_ROOT / configured_manifest
)
SIGNING_PRIVATE_KEY_PATH = os.environ.get("REVIVOR_SIGNING_PRIVATE_KEY")
SIGNING_PUBLIC_KEY_PATH = Path(
    os.environ.get(
        "REVIVOR_SIGNING_PUBLIC_KEY",
        str(PROJECT_ROOT / "revivor_signing_public.pem"),
    )
)
if not SIGNING_PUBLIC_KEY_PATH.is_absolute():
    SIGNING_PUBLIC_KEY_PATH = PROJECT_ROOT / SIGNING_PUBLIC_KEY_PATH
REPORT_OUTPUT_DIR = Path(
    os.environ.get("REVIVOR_REPORT_OUTPUT_DIR", str(PROJECT_ROOT / "reports"))
)
if not REPORT_OUTPUT_DIR.is_absolute():
    REPORT_OUTPUT_DIR = PROJECT_ROOT / REPORT_OUTPUT_DIR
MAX_VERIFY_UPLOAD_BYTES = 25 * 1024 * 1024
DASHBOARD_PATH = BASE_DIR / "static" / "dashboard.html"
QUARANTINE_BASE_URL = "http://127.0.0.1:3001"
REVIVOR_AGENT_URL = "http://127.0.0.1:8181"
logger = logging.getLogger("revivor.integrity")
HEALTH_CACHE_TTL_SECONDS = 1.0
_health_response_cache: tuple[float, dict] | None = None


async def _startup_integrity_status() -> dict:
    if not INTEGRITY_MANIFEST_PATH.exists():
        await asyncio.to_thread(
            build_manifest,
            PROJECT_ROOT,
            INTEGRITY_MANIFEST_PATH,
        )
        logger.warning(
            "No baseline integrity_manifest.json found; initialized new baseline manifest.",
            extra={
                "event": "integrity_baseline_initialized",
                "manifest_path": str(INTEGRITY_MANIFEST_PATH),
            },
        )

    manifest_digest_before = hashlib.sha256(
        INTEGRITY_MANIFEST_PATH.read_bytes()
    ).hexdigest()
    records = await asyncio.to_thread(
        collect_stack_integrity,
        INTEGRITY_MANIFEST_PATH,
        PROJECT_ROOT,
    )
    manifest_digest_after = hashlib.sha256(
        INTEGRITY_MANIFEST_PATH.read_bytes()
    ).hexdigest()
    if manifest_digest_before != manifest_digest_after:
        for record in records:
            record["status"] = "MISMATCH"
            record["detail"] = "Integrity manifest changed during startup verification"
    findings = [
        {
            "component": record["component"],
            "status": record["status"],
        }
        for record in records
        if record["status"] in {"MISMATCH", "MISSING"}
    ]
    status = {
        "status": "CRITICAL" if findings else "VERIFIED",
        "checked_utc": datetime.now(timezone.utc).isoformat(),
        "manifest_path": str(INTEGRITY_MANIFEST_PATH),
        "manifest_sha256": manifest_digest_before,
        "artifacts": records,
        "findings": findings,
    }
    if findings:
        logger.critical(
            "Host runtime integrity verification detected MISMATCH or MISSING artifacts.",
            extra={
                "event": "host_runtime_integrity_failure",
                "manifest_path": str(INTEGRITY_MANIFEST_PATH),
                "findings": findings,
            },
        )
    return status


async def _run_startup_benchmarks(application: FastAPI) -> None:
    await asyncio.sleep(10)
    application.state.performance_benchmark_status = "running"
    baseline = await run_concurrency_benchmark(BASELINE_URL)
    protected = await run_concurrency_benchmark(PROTECTED_URL)
    application.state.performance_benchmarks = (baseline, protected)
    application.state.performance_benchmark_status = "complete"
    logger.info(
        "Background concurrency benchmarks completed.",
        extra={
            "event": "performance_benchmark_complete",
            "baseline_success_rate": baseline["success_rate_percent"],
            "protected_success_rate": protected["success_rate_percent"],
        },
    )


@asynccontextmanager
async def lifespan(application: FastAPI):
    application.state.integrity_status = await _startup_integrity_status()
    application.state.performance_benchmarks = None
    application.state.performance_benchmark_status = "scheduled"
    benchmark_task = (
        asyncio.create_task(_run_startup_benchmarks(application))
        if os.environ.get("REVIVOR_BACKGROUND_BENCHMARK", "0") == "1"
        else None
    )
    try:
        yield
    finally:
        if benchmark_task is not None:
            benchmark_task.cancel()
            try:
                await benchmark_task
            except asyncio.CancelledError:
                pass


app = FastAPI(
    title="Revivor Afternoon Audit",
    description="Local, non-technical security and drift audit dashboard.",
    lifespan=lifespan,
)
engine = AuditEngine()
chaos_drill = ChaosDrill()


class AuditRequest(BaseModel):
    target_url: str


class UnifiedReportRequest(BaseModel):
    audit_run_id: str | None = None
    chaos_run_id: str | None = None
    firmware_verification: dict | None = None


class GauntletRunRequest(BaseModel):
    requests: int = Field(default=2_000, ge=1, le=100_000)
    concurrency: int = Field(default=16, ge=1, le=16)
    session_request_count: int = Field(default=500, ge=1, le=100_000)


@app.get("/", include_in_schema=False)
async def index() -> HTMLResponse:
    return HTMLResponse(content=DASHBOARD_PATH.read_text(encoding="utf-8"))


@app.get("/dashboard", include_in_schema=False)
async def dashboard() -> HTMLResponse:
    return HTMLResponse(content=DASHBOARD_PATH.read_text(encoding="utf-8"))


@app.get("/api/stack")
async def stack_status() -> dict:
    return await engine.query_stack_status()


@app.get("/health")
async def health() -> dict:
    global _health_response_cache
    now = time.monotonic()
    if (
        _health_response_cache is not None
        and now - _health_response_cache[0] < HEALTH_CACHE_TTL_SECONDS
    ):
        return dict(_health_response_cache[1])

    integrity_status = getattr(app.state, "integrity_status", None)
    response = {
        "status": "degraded"
        if integrity_status and integrity_status["status"] == "CRITICAL"
        else "ok",
        "integrity_status": integrity_status,
        "performance_benchmark_status": getattr(
            app.state, "performance_benchmark_status", "not scheduled"
        ),
    }
    _health_response_cache = (now, response)
    return dict(response)


@app.post("/api/v1/run-gauntlet")
async def run_gauntlet_endpoint(
    request: Request,
    options: GauntletRunRequest = GauntletRunRequest(),
) -> dict:
    if request.client is None or request.client.host not in {"127.0.0.1", "::1"}:
        raise HTTPException(
            status_code=403,
            detail="The gauntlet is available only to loopback clients.",
        )
    try:
        return await asyncio.to_thread(
            execute_gauntlet,
            options.requests,
            options.concurrency,
            options.session_request_count,
        )
    except GauntletAlreadyRunning as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (OSError, RuntimeError, ValueError) as exc:
        logger.exception("Loopback gauntlet execution failed.")
        raise HTTPException(status_code=500, detail=str(exc)) from exc


async def _proxy_revivor_agent(
    method: str,
    path: str,
    payload: dict | None = None,
    *,
    leaf_auth: bool = False,
) -> Response:
    headers = {}
    if leaf_auth:
        token = os.environ.get("REVIVOR_LEAF_TOKEN")
        if not token:
            raise HTTPException(status_code=503, detail="Leaf ingestion is not configured.")
        headers["Authorization"] = f"Bearer {token}"
    try:
        async with httpx.AsyncClient(timeout=30.0, trust_env=False) as client:
            upstream = await client.request(
                method,
                f"{REVIVOR_AGENT_URL}{path}",
                json=payload,
                headers=headers,
            )
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=503, detail="The local Revivor agent is unavailable."
        ) from exc
    return Response(
        content=upstream.content,
        status_code=upstream.status_code,
        media_type=upstream.headers.get("content-type", "application/json"),
    )


@app.post("/api/revivor/scan")
async def start_revivor_scan() -> Response:
    return await _proxy_revivor_agent("POST", "/api/revivor/scan")


@app.get("/api/revivor/scan/{scan_id}")
async def revivor_scan_status(scan_id: str) -> Response:
    return await _proxy_revivor_agent("GET", f"/api/revivor/scan/{scan_id}")


@app.get("/api/revivor/scan/{scan_id}/events")
async def revivor_scan_events(scan_id: str) -> StreamingResponse:
    client = httpx.AsyncClient(timeout=None, trust_env=False)
    try:
        request = client.build_request(
            "GET", f"{REVIVOR_AGENT_URL}/api/revivor/scan/{scan_id}/events"
        )
        upstream = await client.send(request, stream=True)
    except httpx.HTTPError as exc:
        await client.aclose()
        raise HTTPException(
            status_code=503, detail="The local Revivor scan progress stream is unavailable."
        ) from exc
    if upstream.status_code >= 400:
        status_code = upstream.status_code
        await upstream.aclose()
        await client.aclose()
        raise HTTPException(status_code=status_code, detail="Revivor scan progress was not found.")

    async def relay_events():
        try:
            async for chunk in upstream.aiter_raw():
                yield chunk
        finally:
            await upstream.aclose()
            await client.aclose()

    return StreamingResponse(
        relay_events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/api/revivor/leaf/ingest")
async def ingest_revivor_leaf(payload: dict) -> Response:
    return await _proxy_revivor_agent(
        "POST", "/api/revivor/leaf/ingest", payload, leaf_auth=True
    )


@app.get("/api/revivor/findings")
async def revivor_findings() -> Response:
    return await _proxy_revivor_agent("GET", "/api/revivor/findings")


@app.post("/api/revivor/remediate")
async def remediate_revivor_finding(payload: dict) -> Response:
    return await _proxy_revivor_agent("POST", "/api/revivor/remediate", payload)


@app.get("/api/revivor/report/{report_format}")
async def revivor_report(report_format: str) -> Response:
    if report_format not in {"technical.md", "audit.pdf", "plain.json", "plain.html"}:
        raise HTTPException(status_code=404, detail="Unsupported Revivor report format.")
    return await _proxy_revivor_agent(
        "GET", f"/api/revivor/report/{report_format}"
    )


@app.post("/api/unified-report")
async def unified_report(request: UnifiedReportRequest) -> dict[str, object]:
    audit = engine.get_status(request.audit_run_id) if request.audit_run_id else None
    drill = (
        chaos_drill.get_status(request.chaos_run_id) if request.chaos_run_id else None
    )
    return await generate_unified_report(
        engine,
        audit,
        drill,
        request.firmware_verification,
        getattr(app.state, "integrity_status", None),
        INTEGRITY_MANIFEST_PATH,
        benchmark_results=getattr(app.state, "performance_benchmarks", None),
        include_benchmarks=False,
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


@app.post("/api/v1/reports/technical.pdf")
async def signed_technical_pdf(request: UnifiedReportRequest) -> Response:
    if not SIGNING_PRIVATE_KEY_PATH:
        raise HTTPException(
            status_code=503,
            detail="Set REVIVOR_SIGNING_PRIVATE_KEY to enable signed PDF exports.",
        )
    if not Path(SIGNING_PRIVATE_KEY_PATH).is_file() or not SIGNING_PUBLIC_KEY_PATH.is_file():
        raise HTTPException(
            status_code=503,
            detail="Configured Revivor Ed25519 signing/private and public keys are unavailable.",
        )

    report = await unified_report(request)
    try:
        report_id = str(UUID(str(report["report_id"])))
    except (KeyError, ValueError) as exc:
        raise HTTPException(
            status_code=500, detail="Generated report has an invalid report ID"
        ) from exc
    evidence_payload = report.get("evidence_payload")
    if (
        not isinstance(evidence_payload, dict)
        or evidence_payload.get("report_id") != report_id
    ):
        raise HTTPException(
            status_code=500,
            detail="Generated report ID does not match its canonical evidence payload",
        )
    try:
        raw_pdf = await render_html_to_pdf(report["technical_html"])
        signed_pdf, evidence_bundle = await asyncio.to_thread(
            sign_pdf_bytes,
            raw_pdf,
            evidence_payload,
            SIGNING_PRIVATE_KEY_PATH,
            SIGNING_PUBLIC_KEY_PATH,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        raise HTTPException(
            status_code=503, detail=f"Signed PDF generation failed: {exc}"
        ) from exc

    REPORT_OUTPUT_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    pdf_path = REPORT_OUTPUT_DIR / f"report_{report_id}.pdf"
    evidence_path = REPORT_OUTPUT_DIR / f"report_{report_id}.evidence.json"
    pdf_temp = pdf_path.with_suffix(".pdf.tmp")
    evidence_temp = evidence_path.with_suffix(".evidence.json.tmp")
    pdf_temp.write_bytes(signed_pdf)
    evidence_temp.write_text(
        json.dumps(evidence_bundle, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    pdf_temp.chmod(0o600)
    evidence_temp.chmod(0o600)
    pdf_temp.replace(pdf_path)
    evidence_temp.replace(evidence_path)
    return Response(
        content=signed_pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{pdf_path.name}"',
            "X-Report-ID": report_id,
        },
    )


@app.get("/api/v1/reports/{report_id}/evidence.json")
async def signed_report_evidence(report_id: str) -> Response:
    try:
        normalized_id = str(UUID(report_id))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="Report evidence not found") from exc
    if normalized_id != report_id:
        raise HTTPException(status_code=404, detail="Report evidence not found")
    evidence_path = REPORT_OUTPUT_DIR / f"report_{report_id}.evidence.json"
    if not evidence_path.is_file():
        raise HTTPException(status_code=404, detail="Report evidence not found")
    return Response(
        evidence_path.read_bytes(),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{evidence_path.name}"'
        },
    )


@app.post("/api/v1/verify-report")
async def verify_report(file: UploadFile = File(...)) -> dict:
    filename = file.filename or ""
    if not filename.lower().endswith((".pdf", ".evidence.json")):
        raise HTTPException(
            status_code=415, detail="Upload a .pdf or .evidence.json report file"
        )
    data = await file.read(MAX_VERIFY_UPLOAD_BYTES + 1)
    await file.close()
    if len(data) > MAX_VERIFY_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Report file exceeds 25 MiB")
    try:
        result = await asyncio.to_thread(
            verify_report_bytes,
            data,
            filename,
            SIGNING_PUBLIC_KEY_PATH,
        )
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return result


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
