from __future__ import annotations

import asyncio
import html
import os
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from html import escape

import httpx

from sinkhole_report import html_capture_section, markdown_capture_section


ENVOY_BASE_URL = "http://127.0.0.1:10000"
AGENT_BASE_URL = "http://127.0.0.1:8181"
QUARANTINE_BASE_URL = "http://127.0.0.1:3001"
SESSION_COUNT = 50
SESSION_ROUNDS = 3
WAVE2_REQUEST_COUNT = 40
WAVE2_CONCURRENCY = 16
REQUEST_TIMEOUT_SECONDS = 8.0
DRILL_USER_AGENT = "Revivor-Local-Chaos-Drill/1.0"


def _markdown_report(
    metrics: dict, sinkhole_captures: dict | None = None
) -> str:
    return f"""# Revivor Chaos Drill Compliance Report

- **Timestamp:** {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
- **Scope:** Bounded requests to fixed loopback services only

## Side-by-side scorecard

| Metric | Result |
|---|---:|
| Legitimate Session Survival Rate | {metrics["legitimate_session_survival_rate"]:.1f}% ({metrics["sessions_survived"]}/{metrics["sessions_attempted"]}) |
| eBPF Syscalls Blocked | {metrics["ebpf_syscalls_blocked"]} |
| Requests Trapped in Chaos Sinkhole | {metrics["requests_trapped_in_chaos_sinkhole"]} |
| Total Recovery Time | {metrics["total_recovery_time_ms"]:.1f} ms |

## Kernel containment probe

- **Safe child-process telemetry observed:** {"Yes" if metrics["kernel_probe"]["event_observed"] else "No"}
- **An eBPF LSM `-EPERM` denial was observed:** {"Yes" if metrics["kernel_probe"]["denial_verified"] else "No"}
- **Parent process remained alive:** {"Yes" if metrics["kernel_probe"]["parent_alive"] else "No"}

This drill does not change kernel policy or force a denial. The blocked-syscall metric reports observed telemetry only; a zero value is not evidence that an LSM denial was verified.

## Wave results

- Legitimate session checks completed: {metrics["sessions_survived"]}/{metrics["sessions_attempted"]}
- Normal Envoy requests passed: {metrics["normal_requests_succeeded"]}/{metrics["normal_requests_attempted"]}
- Bounded `/ai` requests sent: {metrics["edge_requests_sent"]}; marked quarantine responses: {metrics["marked_quarantine_responses"]}
- Local ONNX-scored events observed: {metrics["onnx_scored_events"]}
- Kernel probe status: {escape(metrics["kernel_probe"]["status"])}

{markdown_capture_section(sinkhole_captures)}

Generated locally by Revivor.
"""


def _html_report(metrics: dict, sinkhole_captures: dict | None = None) -> str:
    escape_value = lambda value: html.escape(str(value))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Revivor Chaos Drill Compliance Report</title>
<style>
body{{max-width:900px;margin:2rem auto;padding:2rem;font:16px/1.5 Arial,sans-serif;color:#17202a}}
h1{{color:#14532d}}table{{width:100%;border-collapse:collapse;margin:1rem 0}}
th,td{{border:1px solid #d8e1e5;padding:.65rem;text-align:left}}th{{background:#edf3ef}}
button{{padding:.7rem 1rem;border:0;border-radius:6px;background:#176b45;color:white;font-weight:bold}}
@media print{{button{{display:none}}body{{margin:0;padding:0}}}}
</style></head><body>
<button type="button" onclick="window.print()">Print / Save as PDF</button>
<h1>Revivor Chaos Drill Compliance Report</h1>
<p>Timestamp: {escape_value(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))}</p>
<p>Scope: Bounded requests to fixed loopback services only.</p>
<h2>Side-by-side scorecard</h2><table><thead><tr><th>Metric</th><th>Result</th></tr></thead><tbody>
<tr><td>Legitimate Session Survival Rate</td><td>{metrics["legitimate_session_survival_rate"]:.1f}% ({metrics["sessions_survived"]}/{metrics["sessions_attempted"]})</td></tr>
<tr><td>eBPF Syscalls Blocked</td><td>{metrics["ebpf_syscalls_blocked"]}</td></tr>
<tr><td>Requests Trapped in Chaos Sinkhole</td><td>{metrics["requests_trapped_in_chaos_sinkhole"]}</td></tr>
<tr><td>Total Recovery Time</td><td>{metrics["total_recovery_time_ms"]:.1f} ms</td></tr></tbody></table>
<h2>Kernel containment probe</h2>
<ul><li>Safe child-process telemetry observed: {"Yes" if metrics["kernel_probe"]["event_observed"] else "No"}</li>
<li>An eBPF LSM -EPERM denial was observed: {"Yes" if metrics["kernel_probe"]["denial_verified"] else "No"}</li>
<li>Parent process remained alive: {"Yes" if metrics["kernel_probe"]["parent_alive"] else "No"}</li></ul>
<p>This drill does not change kernel policy or force a denial. Blocked-syscall metrics report observed telemetry only; a zero value is not evidence that an LSM denial was verified.</p>
<h2>Wave results</h2><ul>
<li>Legitimate session checks completed: {metrics["sessions_survived"]}/{metrics["sessions_attempted"]}</li>
<li>Normal Envoy requests passed: {metrics["normal_requests_succeeded"]}/{metrics["normal_requests_attempted"]}</li>
<li>Bounded /ai requests sent: {metrics["edge_requests_sent"]}; marked quarantine responses: {metrics["marked_quarantine_responses"]}</li>
<li>Local ONNX-scored events observed: {metrics["onnx_scored_events"]}</li>
<li>Kernel probe status: {escape_value(metrics["kernel_probe"]["status"])}</li></ul>
{html_capture_section(sinkhole_captures)}
<p>Generated locally by Revivor.</p></body></html>"""


class ChaosDrill:
    def __init__(self) -> None:
        self._runs: dict[str, dict] = {}
        self._lock = threading.Lock()

    def start(self) -> str:
        with self._lock:
            if any(run["status"] == "running" for run in self._runs.values()):
                raise RuntimeError("A chaos drill is already running")
            while len(self._runs) >= 20:
                stale_run_id = next(
                    (
                        run_id
                        for run_id, run in self._runs.items()
                        if run["status"] != "running"
                    ),
                    None,
                )
                if stale_run_id is None:
                    raise RuntimeError("Chaos drill history is full")
                del self._runs[stale_run_id]
            run_id = str(uuid.uuid4())
            self._runs[run_id] = {
                "id": run_id,
                "status": "running",
                "progress": 0,
                "step": "Preparing bounded loopback drill",
                "metrics": {},
                "error": None,
                "reports": {},
            }
        asyncio.create_task(self._run(run_id))
        return run_id

    def get_status(self, run_id: str) -> dict | None:
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                return None
            return {key: value for key, value in run.items() if key != "reports"}

    def get_report(self, run_id: str, report_type: str) -> str | None:
        with self._lock:
            run = self._runs.get(run_id)
            return run["reports"].get(report_type) if run else None

    def _update(self, run_id: str, progress: int, step: str) -> None:
        with self._lock:
            self._runs[run_id]["progress"] = progress
            self._runs[run_id]["step"] = step

    async def _get_json(self, client: httpx.AsyncClient, url: str) -> dict | list:
        response = await client.get(url)
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, (dict, list)):
            raise ValueError(f"Expected a JSON object or array from {url}")
        return payload

    async def _run(self, run_id: str) -> None:
        started = time.perf_counter()
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(REQUEST_TIMEOUT_SECONDS),
                trust_env=False,
                follow_redirects=False,
                headers={"User-Agent": DRILL_USER_AGENT},
                limits=httpx.Limits(max_connections=SESSION_COUNT),
            ) as client:
                self._update(run_id, 5, "Recording baseline telemetry")
                baseline_health, baseline_events, baseline_captures = await asyncio.gather(
                    self._get_json(client, f"{AGENT_BASE_URL}/health"),
                    self._get_json(client, f"{AGENT_BASE_URL}/api/events"),
                    self._get_json(client, f"{QUARANTINE_BASE_URL}/api/captures"),
                )
                if not isinstance(baseline_health, dict) or not isinstance(baseline_events, list):
                    raise ValueError("The Rust agent returned an invalid telemetry response")
                if not isinstance(baseline_captures, dict):
                    raise ValueError("The quarantine listener returned invalid capture telemetry")
                baseline_event_keys = self._event_keys(baseline_events)

                self._update(run_id, 15, "Wave 1: checking 50 local sessions")
                sessions = await self._wave_one(client, run_id)

                self._update(run_id, 40, "Wave 2: sending a capped local /ai burst")
                marked_responses = await self._wave_two(client, run_id)

                wave2_finished = time.perf_counter()
                normal_ok = await self._normal_recovery_check(client)
                recovery_ms = (time.perf_counter() - wave2_finished) * 1000

                self._update(run_id, 75, "Wave 3: observing a benign child-process event")
                kernel_probe = await self._kernel_probe(client)

                self._update(run_id, 90, "Wave 4: measuring recovery and preparing reports")
                final_health, final_events, final_captures = await asyncio.gather(
                    self._get_json(client, f"{AGENT_BASE_URL}/health"),
                    self._get_json(client, f"{AGENT_BASE_URL}/api/events"),
                    self._get_json(
                        client, f"{QUARANTINE_BASE_URL}/api/captures?limit=100"
                    ),
                )
                if (
                    not isinstance(final_health, dict)
                    or not isinstance(final_events, list)
                    or not isinstance(final_captures, dict)
                ):
                    raise ValueError("A local service returned invalid drill telemetry")

            sessions_attempted = SESSION_COUNT
            survival_rate = sessions["survived"] / sessions_attempted * 100
            blocked_before = int(baseline_health.get("blocked_events", 0))
            blocked_after = int(final_health.get("blocked_events", 0))
            captures_before = int(baseline_captures.get("total", 0))
            captures_after = int(final_captures.get("total", 0))
            scored_events = sum(
                1
                for event in final_events
                if isinstance(event, dict)
                and event.get("anomaly_score") is not None
                and self._event_key(event) not in baseline_event_keys
            )
            metrics = {
                "legitimate_session_survival_rate": survival_rate,
                "sessions_survived": sessions["survived"],
                "sessions_attempted": sessions_attempted,
                "ebpf_syscalls_blocked": max(0, blocked_after - blocked_before),
                "requests_trapped_in_chaos_sinkhole": max(
                    0, captures_after - captures_before
                ),
                "total_recovery_time_ms": recovery_ms,
                "normal_requests_succeeded": sessions["normal_succeeded"] + int(normal_ok),
                "normal_requests_attempted": sessions["normal_attempted"] + 1,
                "edge_requests_sent": WAVE2_REQUEST_COUNT,
                "marked_quarantine_responses": marked_responses,
                "onnx_scored_events": scored_events,
                "kernel_probe": kernel_probe,
                "drill_duration_ms": (time.perf_counter() - started) * 1000,
            }
            reports = {
                "markdown": _markdown_report(metrics, final_captures),
                "html": _html_report(metrics, final_captures),
            }
            with self._lock:
                run = self._runs[run_id]
                run.update(
                    status="complete",
                    progress=100,
                    step="Chaos drill complete",
                    completed_at=datetime.now(timezone.utc).isoformat(),
                    metrics=metrics,
                    reports=reports,
                )
        except Exception as exc:
            with self._lock:
                run = self._runs[run_id]
                run.update(
                    status="error",
                    progress=100,
                    step="Chaos drill could not be completed",
                    completed_at=datetime.now(timezone.utc).isoformat(),
                    error=str(exc),
                )

    async def _wave_one(self, client: httpx.AsyncClient, run_id: str) -> dict:
        semaphore = asyncio.Semaphore(SESSION_COUNT)

        async def exercise(index: int) -> tuple[bool, bool]:
            async with semaphore:
                session_id = f"chaos-{run_id}-{index}"
                try:
                    stored = await client.post(
                        f"{AGENT_BASE_URL}/api/sessions/{session_id}",
                        json={"session_id": session_id, "preserved": True},
                    )
                    stored.raise_for_status()
                    session_ok = True
                except httpx.HTTPError:
                    session_ok = False
                normal_successes = 0
                for _ in range(SESSION_ROUNDS):
                    try:
                        retrieved = await client.get(
                            f"{AGENT_BASE_URL}/api/sessions/{session_id}"
                        )
                        retrieved.raise_for_status()
                        session_ok = session_ok and (
                            retrieved.json().get("session_id") == session_id
                            and retrieved.json().get("preserved") is True
                        )
                    except (httpx.HTTPError, ValueError):
                        session_ok = False
                    try:
                        normal = await client.get(f"{ENVOY_BASE_URL}/")
                        normal_successes += 200 <= normal.status_code < 400
                    except httpx.HTTPError:
                        pass
                return session_ok, normal_successes

        results = await asyncio.gather(*(exercise(index) for index in range(SESSION_COUNT)))
        return {
            "survived": sum(session_ok for session_ok, _ in results),
            "normal_succeeded": sum(normal_successes for _, normal_successes in results),
            "normal_attempted": len(results) * SESSION_ROUNDS,
        }

    async def _wave_two(self, client: httpx.AsyncClient, run_id: str) -> int:
        semaphore = asyncio.Semaphore(WAVE2_CONCURRENCY)

        async def send(index: int) -> bool:
            async with semaphore:
                try:
                    response = await client.get(
                        f"{ENVOY_BASE_URL}/ai/chaos-drill/{run_id}/{index}"
                    )
                    return response.headers.get("x-revivor-quarantine") == "true"
                except httpx.HTTPError:
                    return False

        results = await asyncio.gather(
            *(send(index) for index in range(WAVE2_REQUEST_COUNT))
        )
        return sum(results)

    async def _kernel_probe(self, client: httpx.AsyncClient) -> dict:
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            "pass",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        return_code = await process.wait()
        event_observed = False
        denial_verified = False
        child_pid = process.pid
        for _ in range(8):
            events = await self._get_json(client, f"{AGENT_BASE_URL}/api/events")
            if isinstance(events, list):
                child_events = [
                    event
                    for event in events
                    if isinstance(event, dict)
                    and event.get("tgid") == child_pid
                    and event.get("kind") == "exec"
                ]
                if child_events:
                    event_observed = True
                    denial_verified = any(
                        event.get("action") == "blocked" for event in child_events
                    )
                    break
            await asyncio.sleep(0.1)
        parent_pid = os.getpid()
        try:
            os.kill(parent_pid, 0)
            parent_alive = True
        except OSError:
            parent_alive = False
        return {
            "event_observed": event_observed,
            "denial_verified": denial_verified,
            "parent_alive": parent_alive,
            "status": (
                "observed_lsm_denial"
                if denial_verified
                else "safe_child_succeeded"
                if return_code == 0
                else "child_process_failed"
            ),
        }

    @staticmethod
    def _event_key(event: dict) -> tuple:
        return (
            event.get("timestamp_ns"),
            event.get("pid"),
            event.get("tgid"),
            event.get("kind"),
        )

    @classmethod
    def _event_keys(cls, events: list) -> set[tuple]:
        return {
            cls._event_key(event)
            for event in events
            if isinstance(event, dict)
        }

    async def _normal_recovery_check(self, client: httpx.AsyncClient) -> bool:
        try:
            response = await client.get(f"{ENVOY_BASE_URL}/")
            return 200 <= response.status_code < 400
        except httpx.HTTPError:
            return False


async def _run_cli() -> int:
    drill = ChaosDrill()
    run_id = drill.start()
    while True:
        status = drill.get_status(run_id)
        if status is None:
            print("Chaos drill status disappeared.", file=sys.stderr)
            return 1
        if status["status"] == "error":
            print(status["error"], file=sys.stderr)
            return 1
        if status["status"] == "complete":
            report = drill.get_report(run_id, "markdown")
            if report is None:
                print("Chaos drill report is unavailable.", file=sys.stderr)
                return 1
            print(report)
            return 0
        await asyncio.sleep(0.2)


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_run_cli()))
