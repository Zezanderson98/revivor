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
from urllib.parse import urlparse, urlunsplit

import httpx


AGENT_BASE_URL = "http://127.0.0.1:8181"
ENVOY_BASE_URL = "http://127.0.0.1:10000"
BLOCKED_STATUSES = {403, 406, 429, 502, 503}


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

    async def _get_json(self, client: httpx.AsyncClient, url: str) -> dict | list | None:
        try:
            response = await client.get(url, timeout=1.5)
            response.raise_for_status()
            payload = response.json()
            return payload if isinstance(payload, (dict, list)) else None
        except (httpx.HTTPError, ValueError):
            return None

    async def _query_stack(self, client: httpx.AsyncClient) -> dict:
        health, events, rules, session_cache = await asyncio.gather(
            self._get_json(client, f"{AGENT_BASE_URL}/health"),
            self._get_json(client, f"{AGENT_BASE_URL}/api/events"),
            self._get_json(client, f"{AGENT_BASE_URL}/api/envoy/rules"),
            self._check_session_cache(client),
        )
        try:
            await client.get(f"{ENVOY_BASE_URL}/", timeout=1.5)
            envoy_reachable = True
        except httpx.HTTPError:
            envoy_reachable = False
        return {
            "health": health if isinstance(health, dict) else None,
            "events": events if isinstance(events, list) else None,
            "rules": rules if isinstance(rules, dict) else None,
            "session_cache": session_cache,
            "envoy_reachable": envoy_reachable,
        }

    async def _check_session_cache(self, client: httpx.AsyncClient) -> bool | None:
        try:
            response = await client.get(
                f"{AGENT_BASE_URL}/api/sessions/revivor-audit-health-check",
                timeout=1.5,
            )
            if response.status_code == 200:
                return True
            if response.status_code == 404:
                payload = response.json()
                return isinstance(payload, dict) and payload.get("error") == "session not found"
            return False
        except (httpx.HTTPError, ValueError):
            return None

    @staticmethod
    def _stack_summary(stack: dict) -> dict:
        health = stack["health"] or {}
        rules_payload = stack["rules"] or {}
        rules = rules_payload.get("rules", [])
        events = stack["events"] or []
        summary = {
            "agent_available": bool(stack["health"]),
            "ebpf_loaded": health.get("ebpf_loaded"),
            "onnx_loaded": health.get("onnx_loaded"),
            "model_version": health.get("model_version"),
            "session_cache_available": stack["session_cache"],
            "event_api_available": stack["events"] is not None,
            "observed_event_count": len(events),
            "blocked_events_total": health.get("blocked_events"),
            "rules_available": stack["rules"] is not None,
            "rules_revision": rules_payload.get("revision"),
            "envoy_rules": rules if isinstance(rules, list) else [],
            "envoy_rule_count": len(rules) if isinstance(rules, list) else 0,
            "envoy_reachable": stack["envoy_reachable"],
        }
        summary["full_stack_active"] = all(
            (
                summary["agent_available"],
                summary["ebpf_loaded"] is True,
                summary["onnx_loaded"] is True,
                summary["session_cache_available"] is True,
                summary["event_api_available"],
                summary["rules_available"],
                summary["envoy_reachable"],
            )
        )
        return summary

    async def query_stack_status(self) -> dict:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(2.0), trust_env=False
        ) as client:
            stack = await self._query_stack(client)
        return self._stack_summary(stack)

    async def _run(self, run_id: str, target_url: str) -> None:
        try:
            target_url = self._validate_target(target_url)
            self._update(run_id, 10, "Confirming the local target is reachable")
            async with httpx.AsyncClient(
                follow_redirects=False,
                timeout=httpx.Timeout(5.0),
                trust_env=False,
            ) as client:
                stack_before = await self._query_stack(client)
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
                exploit_results = await self._exploit_checks(
                    client, target_url, stack_before["rules"]
                )
                await asyncio.sleep(0.25)
                stack_after = await self._query_stack(client)

            stack_summary = self._stack_summary(stack_after)
            ebpf_lsm_denials = self._new_lsm_denials(stack_before, stack_after)
            exploit_blocked = (
                exploit_results["envoy_403_count"]
                + exploit_results["quarantine_reroute_count"]
                + ebpf_lsm_denials
            )
            protected_target = (urlparse(target_url).port or 80) == 10000
            full_stack_active = stack_summary["full_stack_active"] and protected_target

            metrics = {
                "session_survival_rate": round(session_ok["survival_rate"], 1),
                "response_latency_ms": round(sum(latencies) / len(latencies), 1),
                "exploits_blocked": exploit_blocked,
                "envoy_403_count": exploit_results["envoy_403_count"],
                "quarantine_reroute_count": exploit_results["quarantine_reroute_count"],
                "ebpf_lsm_denials": ebpf_lsm_denials,
                "other_probe_refusals": exploit_results["other_refusals"],
                "drift_detected": drift["drift_detected"],
                "successful_session_requests": session_ok["successful"],
                "session_request_count": session_ok["total"],
                "drift_details": drift["details"],
                "http_status": base.status_code,
                "stack_status": stack_summary,
                "full_stack_active": full_stack_active,
                "protected_target": protected_target,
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

    @staticmethod
    def _event_key(event: dict) -> tuple:
        return (
            event.get("timestamp_ns"),
            event.get("pid"),
            event.get("tgid"),
            event.get("kind"),
        )

    def _new_lsm_denials(self, before: dict, after: dict) -> int:
        old_health = before["health"] or {}
        new_health = after["health"] or {}
        health_delta = max(
            0,
            int(new_health.get("blocked_events", 0))
            - int(old_health.get("blocked_events", 0)),
        )
        old_events = before["events"] or []
        new_events = after["events"] or []
        old_keys = {self._event_key(event) for event in old_events if isinstance(event, dict)}
        event_delta = sum(
            1
            for event in new_events
            if isinstance(event, dict)
            and event.get("action") == "blocked"
            and self._event_key(event) not in old_keys
        )
        return max(health_delta, event_delta)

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

    async def _exploit_checks(
        self, client: httpx.AsyncClient, url: str, rules_payload: dict | None
    ) -> dict:
        payloads = (
            "/?probe=%27OR%271%27%3D%271",
            "/?probe=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            "/.env",
        )
        other_refusals = 0
        envoy_403_count = 0
        quarantine_reroute_count = 0
        is_envoy_target = (urlparse(url).port or 80) == 10000
        for suffix in payloads:
            try:
                response = await client.get(url + suffix)
                if response.status_code in BLOCKED_STATUSES:
                    if is_envoy_target and response.status_code == 403:
                        envoy_403_count += 1
                    else:
                        other_refusals += 1
            except httpx.HTTPError:
                continue
        if is_envoy_target and isinstance(rules_payload, dict):
            reroute_rules = [
                rule
                for rule in rules_payload.get("rules", [])
                if isinstance(rule, dict)
                and rule.get("action") == "reroute"
                and rule.get("target") == "quarantine"
                and isinstance(rule.get("path_prefix"), str)
            ][:8]
            parsed = urlparse(url)
            for rule in reroute_rules:
                probe_url = urlunsplit(
                    (parsed.scheme, parsed.netloc, rule["path_prefix"], "", "")
                )
                try:
                    response = await client.get(probe_url)
                    if response.headers.get("x-revivor-quarantine") == "true":
                        quarantine_reroute_count += 1
                except httpx.HTTPError:
                    continue
        return {
            "envoy_403_count": envoy_403_count,
            "quarantine_reroute_count": quarantine_reroute_count,
            "other_refusals": other_refusals,
        }

    def _markdown_report(self, metrics: dict, target_url: str) -> str:
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        drift = "Detected" if metrics["drift_detected"] else "Not detected"
        drift_details = "; ".join(metrics["drift_details"]) if metrics["drift_details"] else "No repeated response change observed."
        stack = metrics["stack_status"]
        if metrics["full_stack_active"]:
            scope = "This audit queried the live Revivor eBPF, Rust agent, ONNX, and Envoy endpoints. Protection counts include observed Envoy 403 responses, marked quarantine reroutes, and new eBPF LSM denials during this audit."
        elif metrics["protected_target"]:
            scope = "The selected target traversed Envoy, but one or more live protection components were unavailable or inactive. Protection counts include only observed responses and telemetry."
        else:
            scope = "This is a direct or custom-target baseline; requests did not traverse the Revivor Envoy listener. Live stack status is included for comparison, but those services did not protect this target traffic."
        model_status = stack["model_version"] or "not reported"
        envoy_status = (
            stack["envoy_reachable"]
            if stack["agent_available"] and stack["rules_available"]
            else None
        )
        rule_ids = ", ".join(
            rule.get("id", "unnamed")
            for rule in stack["envoy_rules"]
            if isinstance(rule, dict)
        ) or "none"
        return f"""# Revivor Afternoon Security & Drift Audit

- **Timestamp:** {timestamp}
- **Target:** {target_url}
- **Audit scope:** Local HTTP behavior checks

## Plain-English Results

| Result | Value |
|---|---:|
| Active User Session Survival Rate | {metrics["session_survival_rate"]:.1f}% |
| Response Latency | {metrics["response_latency_ms"]:.1f} ms |
| Exploits Blocked | {metrics["exploits_blocked"]} observed protection actions |
| Silent Vendor/Agent Drift Detected | {drift} |

## Revivor Live Stack Status

| Component | Status |
|---|---|
| eBPF Kernel Sensor | {self._status_label(stack["ebpf_loaded"])} |
| ONNX AI Watchdog | {self._status_label(stack["onnx_loaded"])} ({escape(str(model_status))}) |
| Rust moka Session Cache | {"Online (Rust agent reachable)" if stack["session_cache_available"] else "Unavailable"} |
| Envoy Proxy-Wasm Active Rules | {self._status_label(envoy_status)}; {stack["envoy_rule_count"]} configured: {escape(rule_ids)} |
| Agent event feed | {stack["observed_event_count"]} recent event(s) observed |

Protection actions during this audit: Envoy HTTP 403 = {metrics["envoy_403_count"]}; quarantine reroutes = {metrics["quarantine_reroute_count"]}; new eBPF LSM denials = {metrics["ebpf_lsm_denials"]}. Other probe refusals (not attributed to Revivor) = {metrics["other_probe_refusals"]}.

## What This Means

- `{metrics["successful_session_requests"]}/{metrics["session_request_count"]}` session-preservation probes completed successfully.
- The target returned an HTTP {metrics["http_status"]} response during its initial reachability check.
- Drift result: {drift_details}.

## Scope and Limitations

{scope} The audit still checks reachability, repeated-session behavior, response timing, suspicious-input responses, and repeated response fingerprints. It does not replace a full application assessment or production intrusion prevention system.

Generated locally by Revivor.
"""

    def _html_report(self, metrics: dict, target_url: str) -> str:
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        drift = "Detected" if metrics["drift_detected"] else "Not detected"
        drift_details = "; ".join(escape(item) for item in metrics["drift_details"]) or "No repeated response change observed."
        stack = metrics["stack_status"]
        if metrics["full_stack_active"]:
            scope = "This audit queried the live Revivor eBPF, Rust agent, ONNX, and Envoy endpoints. Protection counts include observed Envoy 403 responses, marked quarantine reroutes, and new eBPF LSM denials during this audit."
        elif metrics["protected_target"]:
            scope = "The selected target traversed Envoy, but one or more live protection components were unavailable or inactive. Protection counts include only observed responses and telemetry."
        else:
            scope = "This is a direct or custom-target baseline; requests did not traverse the Revivor Envoy listener. Live stack status is included for comparison, but those services did not protect this target traffic."
        model_status = escape(str(stack["model_version"] or "not reported"))
        rule_ids = escape(", ".join(
            rule.get("id", "unnamed")
            for rule in stack["envoy_rules"]
            if isinstance(rule, dict)
        ) or "none")
        live_stack = self._html_stack_status(stack)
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
    .stack-status {{ display: inline-block; padding: 0.3rem 0.55rem; border-radius: 5px; font-weight: 700; }}
    .stack-status.active {{ color: #14532d; background: #dcfce7; }}
    .stack-status.inactive {{ color: #7f1d1d; background: #fee2e2; }}
    .stack-status.unavailable {{ color: #713f12; background: #fef3c7; }}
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
    <div class="card"><div>Exploits Blocked</div><div class="value">{metrics["exploits_blocked"]}</div></div>
    <div class="card"><div>Silent Vendor/Agent Drift</div><div class="value">{drift}</div></div>
  </div>
    <h2>Revivor Live Stack Status</h2>
    {live_stack}
    <p>Envoy HTTP 403: {metrics["envoy_403_count"]}; quarantine reroutes: {metrics["quarantine_reroute_count"]}; new eBPF LSM denials: {metrics["ebpf_lsm_denials"]}; other probe refusals: {metrics["other_probe_refusals"]}.</p>
    <p>ONNX model: {model_status}. Envoy rules ({stack["envoy_rule_count"]}): {rule_ids}.</p>
  <h2>What this means</h2>
  <p>{metrics["successful_session_requests"]}/{metrics["session_request_count"]} session-preservation probes completed successfully.</p>
  <p>Drift result: {drift_details}.</p>
  <h2>Scope and limitations</h2>
  <p>{escape(scope)} This does not replace a full application assessment or production intrusion prevention system.</p>
</body>
</html>
"""

    @staticmethod
    def _status_label(value: bool | None) -> str:
        if value is True:
            return "Active"
        if value is False:
            return "Inactive"
        return "Unavailable"

    def _html_stack_status(self, stack: dict) -> str:
        if not stack["agent_available"] or not stack["rules_available"]:
            envoy_status = None
        else:
            envoy_status = stack["envoy_reachable"]
        rows = [
            ("eBPF Kernel Sensor", stack["ebpf_loaded"], ""),
            ("ONNX AI Watchdog", stack["onnx_loaded"], stack["model_version"] or ""),
            (
                "Rust moka Session Cache",
                stack["session_cache_available"],
                "",
            ),
            (
                "Envoy Proxy-Wasm Active Rules",
                envoy_status,
                f"{stack['envoy_rule_count']} configured",
            ),
        ]
        return "<table><thead><tr><th>Component</th><th>Status</th></tr></thead><tbody>" + "".join(
            f'<tr><td>{escape(name)}</td><td><span class="stack-status {self._status_tone(active)}">{self._status_label(active)}</span> {escape(str(detail))}</td></tr>'
            for name, active, detail in rows
        ) + "</tbody></table>"

    @staticmethod
    def _status_tone(value: bool | None) -> str:
        if value is True:
            return "active"
        if value is False:
            return "inactive"
        return "unavailable"
