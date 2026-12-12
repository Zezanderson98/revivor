from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import socket
import threading
import time
import uuid
from datetime import datetime, timezone
from html import escape
from urllib.parse import urlparse

import httpx


class AuditEngine:
    def __init__(self) -> None:
        self._runs: dict[str, dict] = {}
        self._lock = threading.Lock()

    def get_status(self, run_id: str) -> dict | None:
        with self._lock:
            return dict(self._runs.get(run_id, {}))

    def start(self, target_url: str) -> str:
        run_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._runs[run_id] = {
                "id": run_id,
                "status": "running",
                "progress": 0,
                "step": "Preparing local audit",
                "target_url": target_url,
                "started_at": now,
                "completed_at": None,
                "metrics": {},
                "error": None,
            }
        asyncio.create_task(self._run(run_id, target_url))
        return run_id

    def _update(self, run_id: str, progress: int, step: str) -> None:
        with self._lock:
            run = self._runs[run_id]
            run["progress"] = progress
            run["step"] = step

    async def _run(self, run_id: str, target_url: str) -> None:
        try:
            target_url = self._validate_target(target_url)
            self._update(run_id, 10, "Confirming the local target is reachable")
            async with httpx.AsyncClient(
                follow_redirects=False,
                timeout=httpx.Timeout(5.0),
                trust_env=False,
            ) as client:
                base = await client.get(target_url)
                base.raise_for_status()
                baseline = self._fingerprint(base)

                self._update(run_id, 35, "Preserving sessions under repeated requests")
                session_ok = await self._session_checks(client, target_url)

                self._update(run_id, 60, "Checking request latency")
                latencies = await self._latency_checks(client, target_url)

                self._update(run_id, 82, "Looking for silent vendor or agent drift")
                drift = await self._drift_checks(client, target_url, baseline)

                self._update(run_id, 92, "Checking whether suspicious input is blocked")
                exploit_blocked = await self._exploit_checks(client, target_url)

            metrics = {
                "session_survival_rate": round(session_ok["survival_rate"], 1),
                "response_latency_ms": round(sum(latencies) / len(latencies), 1),
                "exploits_blocked": exploit_blocked,
                "drift_detected": drift["drift_detected"],
                "successful_session_requests": session_ok["successful"],
                "session_request_count": session_ok["total"],
                "drift_details": drift["details"],
                "http_status": base.status_code,
            }
            report_md = self._markdown_report(metrics, target_url)
            report_html = self._html_report(metrics, target_url)
            with self._lock:
                run = self._runs[run_id]
                run["status"] = "complete"
                run["progress"] = 100
                run["step"] = "Audit complete"
                run["completed_at"] = datetime.now(timezone.utc).isoformat()
                run["metrics"] = metrics
                run["reports"] = {
                    "markdown": report_md,
                    "html": report_html,
                }
        except Exception as exc:
            with self._lock:
                run = self._runs[run_id]
                run["status"] = "error"
                run["progress"] = 100
                run["step"] = "Audit could not be completed"
                run["completed_at"] = datetime.now(timezone.utc).isoformat()
                run["error"] = str(exc)

    def _validate_target(self, raw_url: str) -> str:
        raw_url = raw_url.strip()
        parsed = urlparse(raw_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Enter an http:// or https:// URL.")
        if parsed.username or parsed.password:
            raise ValueError("Usernames and passwords are not allowed in target URLs.")

        try:
            addresses = {info[4][0] for info in socket.getaddrinfo(parsed.hostname, parsed.port or None)}
        except socket.gaierror as exc:
            raise ValueError("The target hostname could not be resolved.") from exc

        allowed = False
        for address in addresses:
            try:
                ip = ipaddress.ip_address(address.split("%", 1)[0])
                if ip.is_loopback or ip.is_private:
                    allowed = True
                    break
            except ValueError:
                continue
        if not allowed:
            raise ValueError("For safety, the audit kit accepts loopback or private-network targets only.")
        return raw_url.rstrip("/")

    def _fingerprint(self, response: httpx.Response) -> dict:
        relevant_headers = {}
        for name in ("server", "location", "content-type", "content-security-policy", "set-cookie"):
            value = response.headers.get(name)
            if value is not None:
                relevant_headers[name] = value
        body = response.content[:65536]
        return {
            "status": response.status_code,
            "headers": relevant_headers,
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "body_length": len(response.content),
        }

    async def _session_checks(self, client: httpx.AsyncClient, url: str) -> dict:
        async def one() -> bool:
            try:
                response = await client.get(url)
                return 200 <= response.status_code < 400
            except httpx.HTTPError:
                return False

        results = await asyncio.gather(*(one() for _ in range(12)))
        successful = sum(results)
        return {
            "successful": successful,
            "total": len(results),
            "survival_rate": successful / len(results) * 100,
        }

    async def _latency_checks(self, client: httpx.AsyncClient, url: str) -> list[float]:
        latencies: list[float] = []
        for _ in range(5):
            started = time.perf_counter()
            try:
                await client.get(url)
            except httpx.HTTPError:
                latencies.append(5000.0)
            else:
                latencies.append((time.perf_counter() - started) * 1000)
        return latencies

    async def _drift_checks(
        self,
        client: httpx.AsyncClient,
        url: str,
        baseline: dict,
    ) -> dict:
        changes: list[str] = []
        for _ in range(3):
            try:
                response = await client.get(url)
                response.raise_for_status()
            except httpx.HTTPError:
                continue
            fingerprint = self._fingerprint(response)
            if fingerprint["status"] != baseline["status"]:
                changes.append("HTTP status changed")
            if fingerprint["body_sha256"] != baseline["body_sha256"]:
                changes.append("Page or agent response content changed")
            if fingerprint["headers"] != baseline["headers"]:
                changes.append("Response headers or redirect behavior changed")
        details = sorted(set(changes))
        return {"drift_detected": len(details) > 0, "details": details}

    async def _exploit_checks(self, client: httpx.AsyncClient, url: str) -> int:
        payloads = (
            "/?probe=%27OR%271%27%3D%271",
            "/?probe=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            "/.env",
        )
        blocked = 0
        for suffix in payloads:
            try:
                response = await client.get(url + suffix)
                if response.status_code in {403, 406, 429, 502, 503}:
                    blocked += 1
            except httpx.HTTPError:
                blocked += 1
        return blocked

    def _markdown_report(self, metrics: dict, target_url: str) -> str:
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        drift = "Detected" if metrics["drift_detected"] else "Not detected"
        drift_details = "; ".join(metrics["drift_details"]) if metrics["drift_details"] else "No repeated response change observed."
        return f"""# Revivor Afternoon Security & Drift Audit

- **Timestamp:** {timestamp}
- **Target:** {target_url}
- **Audit scope:** Local HTTP behavior checks

## Plain-English Results

| Result | Value |
|---|---:|
| Active User Session Survival Rate | {metrics["session_survival_rate"]:.1f}% |
| Response Latency | {metrics["response_latency_ms"]:.1f} ms |
| Exploits Blocked | {metrics["exploits_blocked"]} of 3 test probes |
| Silent Vendor/Agent Drift Detected | {drift} |

## What This Means

- `{metrics["successful_session_requests"]}/{metrics["session_request_count"]}` session-preservation probes completed successfully.
- The target returned an HTTP {metrics["http_status"]} response during its initial reachability check.
- Drift result: {drift_details}.

## Scope and Limitations

This Phase 1 kit checks reachability, repeated-session behavior, response timing, basic suspicious-input responses, and repeated response fingerprints. It does not replace a full application assessment, kernel sensor, ONNX drift model, or production intrusion prevention system.

Generated locally by Revivor.
"""

    def _html_report(self, metrics: dict, target_url: str) -> str:
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        drift = "Detected" if metrics["drift_detected"] else "Not detected"
        drift_details = "; ".join(escape(item) for item in metrics["drift_details"]) or "No repeated response change observed."
        return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Revivor Afternoon Audit Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; max-width: 800px; margin: 2rem auto; color: #17202a; padding: 0 1rem; }}
    h1 {{ color: #5b21b6; }}
    .cards {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1rem; }}
    .card {{ border: 1px solid #d8dde6; border-radius: 12px; padding: 1rem; }}
    .value {{ font-size: 1.7rem; font-weight: 700; }}
    @media print {{ body {{ margin: 0; }} }}
  </style>
</head>
<body>
  <h1>Revivor Afternoon Security &amp; Drift Audit</h1>
  <p><strong>Timestamp:</strong> {escape(timestamp)}</p>
  <p><strong>Target:</strong> {escape(target_url)}</p>
  <div class="cards">
    <div class="card"><div>Active User Session Survival Rate</div><div class="value">{metrics["session_survival_rate"]:.1f}%</div></div>
    <div class="card"><div>Response Latency</div><div class="value">{metrics["response_latency_ms"]:.1f} ms</div></div>
    <div class="card"><div>Exploits Blocked</div><div class="value">{metrics["exploits_blocked"]} of 3</div></div>
    <div class="card"><div>Silent Vendor/Agent Drift</div><div class="value">{drift}</div></div>
  </div>
  <h2>What this means</h2>
  <p>{metrics["successful_session_requests"]}/{metrics["session_request_count"]} session-preservation probes completed successfully.</p>
  <p>Drift result: {drift_details}.</p>
  <h2>Scope and limitations</h2>
  <p>This is a local Phase 1 behavior audit. It does not replace a full assessment or the complete Revivor kernel and ML system.</p>
</body>
</html>
"""
