from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from html import escape

import httpx

from audit_engine import AuditEngine, ENVOY_BASE_URL


BASELINE_URL = "http://127.0.0.1:8000/"
PROTECTED_URL = f"{ENVOY_BASE_URL}/"
REGULATORY_NOTES = (
    (
        "Nigeria NDPA 2023",
        "Evidence relevant to data minimization, access controls, retention, "
        "and incident handling should be assessed against the organization's obligations.",
    ),
    (
        "ISO 27001",
        "Telemetry may support risk treatment, logging, access-control, and "
        "monitoring evidence; this report is not an ISO certification.",
    ),
    (
        "SOC 2",
        "Operational results may support security and availability control "
        "evidence; they do not establish an independent SOC 2 attestation.",
    ),
    (
        "HIPAA",
        "Safeguards apply only where the organization and data are in scope; "
        "this report does not determine covered-entity status or HIPAA compliance.",
    ),
)


async def _measure_latency(client: httpx.AsyncClient, url: str) -> float | None:
    samples: list[float] = []
    for _ in range(3):
        started = time.perf_counter()
        try:
            response = await client.get(url)
            response.raise_for_status()
        except httpx.HTTPError:
            continue
        samples.append((time.perf_counter() - started) * 1000)
    return sum(samples) / len(samples) if samples else None


async def generate_unified_report(
    engine: AuditEngine,
    audit: dict | None,
    drill: dict | None,
    firmware_verification: dict | None,
) -> dict[str, str]:
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(2.0),
        trust_env=False,
        follow_redirects=False,
    ) as client:
        stack_payload = await engine._query_stack(client)
        captures = await engine._query_sinkhole_captures(client)
        baseline_latency, protected_latency = await asyncio.gather(
            _measure_latency(client, BASELINE_URL),
            _measure_latency(client, PROTECTED_URL),
        )

    snapshot = {
        "stack": engine._stack_summary(stack_payload),
        "health": stack_payload.get("health") or {},
        "events": stack_payload.get("events") or [],
        "captures": captures,
        "baseline_latency_ms": baseline_latency,
        "protected_latency_ms": protected_latency,
    }
    return {
        "html": render_html_report(snapshot, audit, drill, firmware_verification),
        "markdown": render_markdown_report(
            snapshot, audit, drill, firmware_verification
        ),
    }


def _md(value: object) -> str:
    return (
        str(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _status(value: object) -> str:
    if value is True:
        return "Active"
    if value is False:
        return "Inactive"
    return "Unavailable"


def _metrics(run: dict | None) -> dict | None:
    if not isinstance(run, dict) or run.get("status") != "complete":
        return None
    result = run.get("metrics")
    return result if isinstance(result, dict) else None


def _latest_scored_event(events: list) -> dict | None:
    scored = [
        event
        for event in events
        if isinstance(event, dict) and event.get("anomaly_score") is not None
    ]
    return max(scored, key=lambda event: event.get("timestamp_ns", 0), default=None)


def _latency(value: float | None) -> str:
    return f"{value:.2f} ms average (3 local requests)" if value is not None else "Unavailable"


def _rules(stack: dict) -> list[tuple[str, str, str, str]]:
    return [
        (
            str(rule.get("id") or "Unnamed rule"),
            str(rule.get("action") or "Not reported"),
            str(rule.get("path_prefix") or "Any path"),
            str(rule.get("target") or "Not applicable"),
        )
        for rule in stack.get("envoy_rules", [])
        if isinstance(rule, dict)
    ]


def _capture_rows(payload: dict | None) -> tuple[int, list[dict]] | None:
    if not isinstance(payload, dict):
        return None
    total = payload.get("total_captured", payload.get("total"))
    captures = payload.get("captures")
    if (
        not isinstance(total, int)
        or isinstance(total, bool)
        or not isinstance(captures, list)
    ):
        return None
    return total, [capture for capture in captures if isinstance(capture, dict)]


def _method_path(capture: dict) -> str:
    return " ".join(
        str(value)
        for value in (capture.get("method"), capture.get("source_path"))
        if value
    ) or "Not reported"


def _markdown_captures(payload: dict | None) -> str:
    data = _capture_rows(payload)
    if data is None:
        return """## Section 3 — Live Chaos Sinkhole (:3001) Threat Captures

Live sinkhole telemetry was unavailable when this report was generated.
"""

    total, captures = data
    rows = []
    for capture in captures:
        values = (
            capture.get("timestamp"),
            _method_path(capture),
            capture.get("user_agent"),
            capture.get("canary_token"),
            capture.get("body_sha256"),
        )
        rows.append("| " + " | ".join(_md(value or "") for value in values) + " |")
    table = "\n".join(
        [
            "| Timestamp | Method & Path | User-Agent | Canary Token | Payload SHA-256 |",
            "|---|---|---|---|---|",
            *rows,
        ]
    )
    entries = table if rows else "No recent capture entries were returned."
    return f"""## Section 3 — Live Chaos Sinkhole (:3001) Threat Captures

**Total cumulative probes trapped:** {total}

Showing {len(captures)} recent capture entr{"y" if len(captures) == 1 else "ies"}.

{entries}
"""


def _html_captures(payload: dict | None) -> str:
    data = _capture_rows(payload)
    if data is None:
        return """<section><h2>Section 3 — Live Chaos Sinkhole (:3001) Threat Captures</h2>
<p>Live sinkhole telemetry was unavailable when this report was generated.</p></section>"""

    total, captures = data
    if captures:
        rows = "".join(
            "<tr>"
            f"<td>{escape(str(capture.get('timestamp') or ''))}</td>"
            f"<td>{escape(_method_path(capture))}</td>"
            f"<td>{escape(str(capture.get('user_agent') or ''))}</td>"
            f"<td>{escape(str(capture.get('canary_token') or ''))}</td>"
            f"<td>{escape(str(capture.get('body_sha256') or ''))}</td>"
            "</tr>"
            for capture in captures
        )
    else:
        rows = '<tr><td colspan="5">No recent capture entries were returned.</td></tr>'

    return f"""<section><h2>Section 3 — Live Chaos Sinkhole (:3001) Threat Captures</h2>
<p><strong>Total cumulative probes trapped:</strong> {total}</p>
<p>Showing {len(captures)} recent capture entr{"y" if len(captures) == 1 else "ies"}.</p>
<table><thead><tr><th>Timestamp</th><th>Method &amp; Path</th><th>User-Agent</th><th>Canary Token</th><th>Payload SHA-256</th></tr></thead>
<tbody>{rows}</tbody></table></section>"""


def _session_survival(audit_metrics: dict | None, drill_metrics: dict | None) -> str:
    if drill_metrics:
        return (
            f"{drill_metrics.get('legitimate_session_survival_rate', 'Unavailable')}% "
            f"({drill_metrics.get('sessions_survived', 'Unavailable')}/"
            f"{drill_metrics.get('sessions_attempted', 'Unavailable')}) in latest 50-session drill"
        )
    if audit_metrics:
        return (
            f"{audit_metrics.get('session_survival_rate', 'Unavailable')}% "
            f"({audit_metrics.get('successful_session_requests', 'Unavailable')}/"
            f"{audit_metrics.get('session_request_count', 'Unavailable')}) in latest audit"
        )
    return "Unavailable; no completed audit or chaos drill"


def _drill_markdown(drill: dict | None, metrics: dict | None) -> str:
    if metrics:
        probe = metrics.get("kernel_probe") or {}
        return f"""- **Status:** Complete
- **Legitimate session survival:** {metrics.get("legitimate_session_survival_rate", "Unavailable")}% ({metrics.get("sessions_survived", "Unavailable")}/{metrics.get("sessions_attempted", "Unavailable")})
- **Edge flood containment:** {metrics.get("marked_quarantine_responses", "Unavailable")} marked quarantine responses from {metrics.get("edge_requests_sent", "Unavailable")} requests
- **Kernel probe:** event observed={probe.get("event_observed", "Unavailable")}; LSM denial verified={probe.get("denial_verified", "Unavailable")}; parent alive={probe.get("parent_alive", "Unavailable")}
- **Total recovery time:** {metrics.get("total_recovery_time_ms", "Unavailable")} ms
- **Normal Envoy requests:** {metrics.get("normal_requests_succeeded", "Unavailable")}/{metrics.get("normal_requests_attempted", "Unavailable")} succeeded"""
    status = drill.get("status") if isinstance(drill, dict) else None
    return (
        f"No completed 4-wave drill is available (latest status: {status})."
        if status
        else "No 4-wave drill was run in this dashboard session."
    )


def _drill_html(drill: dict | None, metrics: dict | None) -> str:
    if not metrics:
        status = drill.get("status") if isinstance(drill, dict) else None
        message = (
            f"No completed 4-wave drill is available (latest status: {status})."
            if status
            else "No 4-wave drill was run in this dashboard session."
        )
        return f"<p>{escape(message)}</p>"

    probe = metrics.get("kernel_probe") or {}
    values = (
        ("Status", "Complete"),
        (
            "Legitimate session survival",
            f"{metrics.get('legitimate_session_survival_rate', 'Unavailable')}% "
            f"({metrics.get('sessions_survived', 'Unavailable')}/{metrics.get('sessions_attempted', 'Unavailable')})",
        ),
        (
            "Edge flood containment",
            f"{metrics.get('marked_quarantine_responses', 'Unavailable')} marked quarantine responses "
            f"from {metrics.get('edge_requests_sent', 'Unavailable')} requests",
        ),
        ("Kernel event observed", probe.get("event_observed", "Unavailable")),
        ("LSM denial verified", probe.get("denial_verified", "Unavailable")),
        ("Parent process alive", probe.get("parent_alive", "Unavailable")),
        ("Total recovery time", f"{metrics.get('total_recovery_time_ms', 'Unavailable')} ms"),
        (
            "Normal Envoy requests",
            f"{metrics.get('normal_requests_succeeded', 'Unavailable')}/"
            f"{metrics.get('normal_requests_attempted', 'Unavailable')} succeeded",
        ),
    )
    return "<table><thead><tr><th>Result</th><th>Value</th></tr></thead><tbody>" + "".join(
        f"<tr><th>{escape(label)}</th><td>{escape(str(value))}</td></tr>"
        for label, value in values
    ) + "</tbody></table>"


def _firmware_markdown(verification: dict | None) -> str:
    if not isinstance(verification, dict):
        return "No browser-based firmware checksum verification was run in this dashboard session."
    fields = (
        ("Result", verification.get("outcome", "Not reported")),
        ("File", str(verification.get("fileName", "Unknown"))[:512]),
        ("File size", f"{verification.get('fileSize', 'Not reported')} bytes"),
        ("Computed SHA-256", verification.get("hash", "Not reported")),
        ("Expected SHA-256", verification.get("expectedHash") or "Not supplied; baseline only"),
        ("Checked (UTC)", verification.get("checkedAt", "Not reported")),
    )
    return "\n".join(f"- **{label}:** {_md(value)}" for label, value in fields) + "\n- Hashed locally in the browser; file not uploaded."


def _firmware_html(verification: dict | None) -> str:
    if not isinstance(verification, dict):
        return "<tr><td colspan=\"2\">No browser-based firmware checksum verification was run in this dashboard session.</td></tr>"
    fields = (
        ("Result", verification.get("outcome", "Not reported")),
        ("File", str(verification.get("fileName", "Unknown"))[:512]),
        ("File size", f"{verification.get('fileSize', 'Not reported')} bytes"),
        ("Computed SHA-256", verification.get("hash", "Not reported")),
        ("Expected SHA-256", verification.get("expectedHash") or "Not supplied; baseline only"),
        ("Checked (UTC)", verification.get("checkedAt", "Not reported")),
        ("Processing", "Hashed locally in the browser; file not uploaded"),
    )
    return "".join(
        f"<tr><th>{escape(label)}</th><td>{escape(str(value))}</td></tr>"
        for label, value in fields
    )


def render_markdown_report(
    snapshot: dict,
    audit: dict | None,
    drill: dict | None,
    firmware_verification: dict | None,
) -> str:
    stack = snapshot.get("stack") or {}
    health = snapshot.get("health") or {}
    events = snapshot.get("events") or []
    audit_metrics = _metrics(audit)
    drill_metrics = _metrics(drill)
    rules = _rules(stack)
    rule_rows = "\n".join(
        "| " + " | ".join(_md(value) for value in rule) + " |" for rule in rules
    ) or "| No active rules reported | — | — | — |"
    latest = _latest_scored_event(events)
    latest_score = (
        f"{latest.get('anomaly_score')} (timestamp_ns={latest.get('timestamp_ns')})"
        if latest
        else "Unavailable; no scored event reported"
    )
    drift = (
        "Detected" if audit_metrics.get("drift_detected") else "Not detected"
    ) if audit_metrics else "Unavailable"
    drift_detail = (
        "; ".join(audit_metrics.get("drift_details") or [])
        if audit_metrics
        else "No completed audit result"
    )
    regulations = "\n".join(
        f"- **{_md(name)}:** {_md(note)}" for name, note in REGULATORY_NOTES
    )
    return f"""# Revivor Complete Full-Stack Audit Report

Generated (UTC): {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}

## Section 1 — Full-Stack Runtime Health & Session Resilience

### Linux eBPF LSM
- Status: {_status(stack.get("ebpf_loaded"))}
- Observed -EPERM denials: {health.get("blocked_events", "Unavailable")}
- Ring buffer events: {health.get("event_count", "Unavailable")} cumulative; {len(events)} currently reported in the event feed

### Rust + moka Healing Agent
- Status: {_status(stack.get("agent_available"))}
- moka session cache: {_status(stack.get("session_cache_available"))}
- Active User Session Survival Rate: {_md(_session_survival(audit_metrics, drill_metrics))}

### Envoy + Proxy-Wasm Edge
- Status: {_status(stack.get("envoy_reachable"))}
- Active quarantine/block rules: {stack.get("envoy_rule_count", "Unavailable")}

| Rule ID | Action | Path prefix | Target |
|---|---|---|---|
{rule_rows}

- Baseline :8000 latency: {_latency(snapshot.get("baseline_latency_ms"))}
- Protected :10000 latency: {_latency(snapshot.get("protected_latency_ms"))}

### Local ONNX Engine
- Status: {_status(health.get("onnx_loaded"))}
- Active model SHA-256: {_md(health.get("model_version") or "Unavailable")}
- Latest behavioral drift score: {_md(latest_score)}
- Latest audit drift result: {drift} — {_md(drift_detail)}

## Section 2 — Multi-Vector 4-Wave Adversarial Drill Scorecard

{_drill_markdown(drill, drill_metrics)}

{_markdown_captures(snapshot.get("captures"))}

## Section 4 — Web Crypto Firmware & Update Integrity Verification

{_firmware_markdown(firmware_verification)}

## Section 5 — Regulatory Alignment Summary

{regulations}

This alignment summary is informational only, not legal advice, certification, or a determination of compliance. Applicability and control effectiveness must be assessed by the organization.
"""


def render_html_report(
    snapshot: dict,
    audit: dict | None,
    drill: dict | None,
    firmware_verification: dict | None,
) -> str:
    stack = snapshot.get("stack") or {}
    health = snapshot.get("health") or {}
    events = snapshot.get("events") or []
    audit_metrics = _metrics(audit)
    drill_metrics = _metrics(drill)
    rules = _rules(stack)
    rule_rows = "".join(
        "<tr>" + "".join(f"<td>{escape(value)}</td>" for value in rule) + "</tr>"
        for rule in rules
    ) or '<tr><td colspan="4">No active rules reported.</td></tr>'
    latest = _latest_scored_event(events)
    latest_score = (
        f"{latest.get('anomaly_score')} (timestamp_ns={latest.get('timestamp_ns')})"
        if latest
        else "Unavailable; no scored event reported"
    )
    drift = (
        "Detected" if audit_metrics.get("drift_detected") else "Not detected"
    ) if audit_metrics else "Unavailable"
    drift_detail = (
        "; ".join(audit_metrics.get("drift_details") or [])
        if audit_metrics
        else "No completed audit result"
    )
    regulation_rows = "".join(
        f"<li><strong>{escape(name)}:</strong> {escape(note)}</li>"
        for name, note in REGULATORY_NOTES
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Revivor Complete Full-Stack Audit Report</title>
<style>
:root{{font-family:Arial,Helvetica,sans-serif;color:#17202a;background:#edf2f5}}
*{{box-sizing:border-box}}body{{max-width:1000px;margin:2rem auto;padding:2.5rem;background:white;line-height:1.45}}
h1{{color:#14532d}}h2{{margin:1.8rem 0 .7rem;border-bottom:2px solid #d8e1e5;padding-bottom:.35rem}}
h3{{margin:1.25rem 0 .4rem;color:#14532d}}
table{{width:100%;border-collapse:collapse;table-layout:fixed;margin:.7rem 0 1rem}}
th,td{{border:1px solid #cbd5dc;padding:.5rem;text-align:left;vertical-align:top;overflow-wrap:anywhere;word-break:break-word}}
th{{background:#edf3ef}}button{{border:0;border-radius:6px;padding:.7rem 1rem;background:#176b45;color:white;font-weight:bold}}
.meta{{color:#52616b}}.disclaimer{{padding:.8rem;background:#f3f6f8;border-left:4px solid #8290a1}}
@media print{{@page{{size:auto;margin:14mm}}:root{{background:white}}body{{max-width:none;margin:0;padding:0;font-size:9pt}}
button{{display:none}}h1,h2,h3{{color:#17202a}}section{{break-inside:auto}}table{{break-inside:auto}}
thead{{display:table-header-group}}tr{{break-inside:avoid;page-break-inside:avoid}}}}
</style></head><body>
<button type="button" onclick="window.print()">Print / Save as PDF</button>
<h1>Revivor Complete Full-Stack Audit Report</h1>
<p class="meta">Generated (UTC): {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}</p>
<section><h2>Section 1 — Full-Stack Runtime Health &amp; Session Resilience</h2>
<h3>Linux eBPF LSM</h3><ul>
<li>Status: {escape(_status(stack.get("ebpf_loaded")))}</li>
<li>Observed -EPERM denials: {escape(str(health.get("blocked_events", "Unavailable")))}</li>
<li>Ring buffer events: {escape(str(health.get("event_count", "Unavailable")))} cumulative; {len(events)} currently reported in the event feed</li></ul>
<h3>Rust + moka Healing Agent</h3><ul>
<li>Status: {escape(_status(stack.get("agent_available")))}</li>
<li>moka session cache: {escape(_status(stack.get("session_cache_available")))}</li>
<li>Active User Session Survival Rate: {escape(_session_survival(audit_metrics, drill_metrics))}</li></ul>
<h3>Envoy + Proxy-Wasm Edge</h3><ul>
<li>Status: {escape(_status(stack.get("envoy_reachable")))}</li>
<li>Active quarantine/block rules: {escape(str(stack.get("envoy_rule_count", "Unavailable")))}</li>
<li>Baseline :8000 latency: {escape(_latency(snapshot.get("baseline_latency_ms")))}</li>
<li>Protected :10000 latency: {escape(_latency(snapshot.get("protected_latency_ms")))}</li></ul>
<table><thead><tr><th>Rule ID</th><th>Action</th><th>Path prefix</th><th>Target</th></tr></thead><tbody>{rule_rows}</tbody></table>
<h3>Local ONNX Engine</h3><ul>
<li>Status: {escape(_status(health.get("onnx_loaded")))}</li>
<li>Active model SHA-256: {escape(str(health.get("model_version") or "Unavailable"))}</li>
<li>Latest behavioral drift score: {escape(latest_score)}</li>
<li>Latest audit drift result: {escape(drift)} — {escape(drift_detail)}</li></ul></section>
<section><h2>Section 2 — Multi-Vector 4-Wave Adversarial Drill Scorecard</h2>{_drill_html(drill, drill_metrics)}</section>
{_html_captures(snapshot.get("captures"))}
<section><h2>Section 4 — Web Crypto Firmware &amp; Update Integrity Verification</h2>
<table><tbody>{_firmware_html(firmware_verification)}</tbody></table></section>
<section><h2>Section 5 — Regulatory Alignment Summary</h2><ul>{regulation_rows}</ul>
<p class="disclaimer">Informational control-alignment summary only; not legal advice, certification, or a determination of compliance. Applicability and control effectiveness must be assessed by the organization.</p></section>
<p class="meta">Generated locally by Revivor.</p></body></html>"""
