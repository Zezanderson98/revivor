from __future__ import annotations

import asyncio
import hashlib
import os
import secrets
import threading
from collections import deque
from datetime import datetime, timezone

from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse


MAX_BODY_BYTES = 1_048_576
CAPTURE_LIMIT = 500


def _configured_delay() -> float:
    value = float(os.environ.get("REVIVOR_QUARANTINE_DELAY_SECONDS", "1.5"))
    if not 0 <= value <= 30:
        raise ValueError("REVIVOR_QUARANTINE_DELAY_SECONDS must be between 0 and 30")
    return value


TARPIT_DELAY_SECONDS = _configured_delay()
app = FastAPI(title="Revivor Chaos Sinkhole", docs_url=None, redoc_url=None)
_captures: deque[dict] = deque(maxlen=CAPTURE_LIMIT)
_capture_lock = threading.Lock()
_total_captures = 0


async def _hash_request_body(request: Request) -> tuple[str, bool]:
    digest = hashlib.sha256()
    size = 0
    truncated = False
    async for chunk in request.stream():
        remaining = MAX_BODY_BYTES - size
        digest.update(chunk[:remaining])
        size += len(chunk)
        if size > MAX_BODY_BYTES:
            truncated = True
            break
    return digest.hexdigest(), truncated


async def _apply_tarpit_delay() -> None:
    await asyncio.sleep(TARPIT_DELAY_SECONDS)


@app.get("/api/captures")
async def captures(limit: int = Query(default=20, ge=1, le=100)) -> dict:
    with _capture_lock:
        return {
            "total": _total_captures,
            "captures": list(reversed(_captures))[:limit],
        }


@app.api_route(
    "/",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
)
@app.api_route(
    "/{path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
)
async def sinkhole(request: Request, path: str = "") -> JSONResponse:
    global _total_captures

    body_sha256, body_truncated = await _hash_request_body(request)
    canary_token = secrets.token_urlsafe(18)
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_path": request.url.path[:2048],
        "method": request.method,
        "user_agent": request.headers.get("user-agent", "")[:512],
        "body_sha256": body_sha256,
        "body_truncated": body_truncated,
        "canary_token": canary_token,
    }
    with _capture_lock:
        _captures.append(record)
        _total_captures += 1

    await _apply_tarpit_delay()

    status_code = 413 if body_truncated else 200
    response = JSONResponse(
        status_code=status_code,
        content={
            "status": "accepted" if not body_truncated else "payload_too_large",
            "decoy_status": "queued_for_review",
            "case_id": canary_token,
            "canary_token": canary_token,
            "message": "Your request has been received and is being reviewed.",
        },
        headers={"X-Revivor-Quarantine": "true"},
    )
    if request.method == "HEAD":
        response.body = b""
        response.headers["content-length"] = "0"
    return response


def main() -> None:
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=3001)


if __name__ == "__main__":
    main()
