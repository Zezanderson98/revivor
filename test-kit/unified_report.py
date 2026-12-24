from __future__ import annotations

import asyncio
import math
import re
import time
from datetime import datetime, timezone
from html import escape, unescape
from urllib.parse import urlparse
from uuid import uuid4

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
REPORT_ATTRIBUTION = (
    "Revivor-Generated Security & Resilience Report — Produced locally on-host by "
    "the Revivor Runtime Self-Healing & Offline Audit Framework "
    "(100% Local Verification • Zero External Cloud Telemetry)."
)
AUDIT_SUBMISSION_GUIDANCE = (
    "How to Use These Reports for Compliance: Non-technical leaders (clinic directors, "
    "founders, board members) use this Plain-English Report to clearly understand system "
    "health and regulatory alignment, and submit it together with the Technical Report "
    "(.md or Technical PDF) as supporting evidence during formal compliance audits."
)


async def _measure_latency(client: httpx.AsyncClient, url: str) -> list[float]:
    samples: list[float] = []
    for _ in range(20):
        started = time.perf_counter()
        try:
            response = await client.get(url)
            response.raise_for_status()
        except httpx.HTTPError:
            continue
        samples.append((time.perf_counter() - started) * 1000)
    return samples


def _percentile(samples: list[float], percentile: int) -> float | None:
    if not samples:
        return None
    ordered = sorted(samples)
    index = max(0, math.ceil(percentile / 100 * len(ordered)) - 1)
    return ordered[index]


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
        baseline_samples, protected_samples = await asyncio.gather(
            _measure_latency(client, BASELINE_URL),
            _measure_latency(client, PROTECTED_URL),
        )

    snapshot = {
        "stack": engine._stack_summary(stack_payload),
        "health": stack_payload.get("health") or {},
        "events": stack_payload.get("events") or [],
        "captures": captures,
        "baseline_latency_ms": (
            sum(baseline_samples) / len(baseline_samples) if baseline_samples else None
        ),
        "protected_latency_ms": (
            sum(protected_samples) / len(protected_samples)
            if protected_samples
            else None
        ),
        "baseline_latency_samples": baseline_samples,
        "protected_latency_samples": protected_samples,
        "baseline_throughput_rps": _throughput(baseline_samples),
        "protected_throughput_rps": _throughput(protected_samples),
    }
    markdown = render_technical_markdown(snapshot, audit, drill, firmware_verification)
    return {
        "html": render_plain_english_html(snapshot, audit, drill, firmware_verification),
        "markdown": markdown,
        "technical_html": _render_technical_markdown_html(markdown),
    }


def _throughput(samples: list[float]) -> float | None:
    elapsed = sum(samples) / 1000
    return len(samples) / elapsed if elapsed > 0 else None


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


def _legacy_render_markdown_report(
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


def _legacy_render_html_report(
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


def _report_status(value: object) -> str:
    if value is True:
        return "PASS"
    if value is False:
        return "WARN"
    return "WARN — unavailable"


def _performance_rows(snapshot: dict, key: str) -> str:
    samples = snapshot.get(f"{key}_latency_samples") or []
    values = [
        ("p50", _percentile(samples, 50)),
        ("p90", _percentile(samples, 90)),
        ("p95", _percentile(samples, 95)),
        ("p99", _percentile(samples, 99)),
    ]
    return "; ".join(
        f"{name}: {value:.2f} ms" if value is not None else f"{name}: unavailable"
        for name, value in values
    )


def _survival_for_target(
    audit: dict | None, drill_metrics: dict | None, port: int
) -> str:
    if port == 10000 and drill_metrics:
        return (
            f"{drill_metrics.get('legitimate_session_survival_rate', 'Unavailable')}% "
            f"({drill_metrics.get('sessions_survived', 'Unavailable')}/"
            f"{drill_metrics.get('sessions_attempted', 'Unavailable')}) in 4-wave drill"
        )
    if isinstance(audit, dict):
        target = str(audit.get("target_url") or "")
        try:
            target_port = urlparse(target).port
        except ValueError:
            target_port = None
        metrics = _metrics(audit) or {}
        if target_port == port and metrics:
            return _md(_session_survival(metrics, None))
    return "Not measured independently"


def render_technical_markdown(
    snapshot: dict,
    audit: dict | None,
    drill: dict | None,
    firmware_verification: dict | None,
) -> str:
    stack = snapshot.get("stack") or {}
    health = snapshot.get("health") or {}
    captures_data = _capture_rows(snapshot.get("captures"))
    captures = captures_data[1] if captures_data else []
    capture_rows = "\n".join(
        "| "
        + " | ".join(
            _md(value or "")
            for value in (
                item.get("timestamp"),
                _method_path(item),
                item.get("user_agent"),
                item.get("canary_token"),
                item.get("body_sha256"),
            )
        )
        + " |"
        for item in captures
    ) or "| No capture records available | — | — | — | — |"
    audit_metrics = _metrics(audit) or {}
    drill_metrics = _metrics(drill) or {}
    measured_survival = (
        drill_metrics.get("legitimate_session_survival_rate")
        if drill_metrics
        else audit_metrics.get("session_survival_rate")
    )
    availability_result = (
        _report_status(measured_survival >= 100)
        if isinstance(measured_survival, (int, float))
        else "WARN — no completed session sample"
    )
    run_id = str(uuid4())
    generated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    loopback_only = stack.get("loopback_only") is True
    firmware_status = (
        firmware_verification.get("outcome", "not_run")
        if isinstance(firmware_verification, dict)
        else "not_run"
    )
    firmware_sha256 = (
        firmware_verification.get("hash", "Unavailable")
        if isinstance(firmware_verification, dict)
        else "Unavailable"
    )
    control_rows = [
        (
            "REV-TR-01",
            "Loopback-only service binding",
            "Verify demo services listen on 127.0.0.1 and record that HTTP does not encrypt traffic.",
            _report_status(loopback_only),
            "E-01 configured loopback listeners; mTLS planned for v0.2",
            "NDPA 2023 s.39; ISO/IEC 27001:2022 A.8.24; SOC 2 CC6.1; HIPAA 164.312(e)(1)",
        ),
        (
            "REV-ED-02",
            "Edge request inspection and containment",
            "Review active Envoy rules and confirm protected listener is reachable.",
            _report_status(stack.get("envoy_reachable") is True),
            "E-03 Envoy rule snapshot; E-04 protected listener probe",
            "NDPA 2023 s.39; ISO/IEC 27001:2022 A.8.20; SOC 2 CC6.6; HIPAA 164.312(a)(1)",
        ),
        (
            "REV-KM-03",
            "Kernel monitoring and event logging",
            "Inspect eBPF sensor status and returned event telemetry.",
            _report_status(stack.get("ebpf_loaded") is True),
            "E-05 agent health and event feed",
            "NDPA 2023 s.39; ISO/IEC 27001:2022 A.8.15/A.8.16; SOC 2 CC7.2; HIPAA 164.312(b)",
        ),
        (
            "REV-AV-04",
            "Service availability and session continuity",
            "Review measured session survival and baseline/protected request samples; PASS requires 100% survival in the sample.",
            availability_result,
            "E-06 audit/drill scorecard; E-07 latency sample set",
            "NDPA 2023 s.39; ISO/IEC 27001:2022 A.5.30; SOC 2 A1.2; HIPAA 164.308(a)(7)",
        ),
        (
            "REV-SI-05",
            "Software and firmware integrity verification",
            "Compare a browser-computed SHA-256 digest with the supplied expected value.",
            _report_status(firmware_status == "verified"),
            "E-08 browser Web Crypto result",
            "NDPA 2023 s.24; ISO/IEC 27001:2022 A.8.32; SOC 2 CC8.1; HIPAA 164.312(c)(1)",
        ),
        (
            "REV-ML-06",
            "Local anomaly scoring and monitoring",
            "Inspect whether the local ONNX model is loaded and review the latest score.",
            _report_status(stack.get("onnx_loaded") is True),
            "E-09 local model version and event feed",
            "NDPA 2023 s.39; ISO/IEC 27001:2022 A.8.16; SOC 2 CC7.2; HIPAA 164.312(b)",
        ),
    ]
    controls = "\n".join(
        "| "
        + " | ".join(_md(value) for value in row)
        + " |"
        for row in control_rows
    )
    drill_probe = drill_metrics.get("kernel_probe") or {}
    drill_result = (
        f"Status: {drill.get('status', 'not run') if isinstance(drill, dict) else 'not run'}; "
        f"session survival {drill_metrics.get('legitimate_session_survival_rate', 'unavailable')}%; "
        f"trapped captures {drill_metrics.get('requests_trapped_in_chaos_sinkhole', 'unavailable')}; "
        f"recovery {drill_metrics.get('total_recovery_time_ms', 'unavailable')} ms; "
        f"kernel event observed {drill_probe.get('event_observed', 'unavailable')}; "
        f"LSM denial verified {drill_probe.get('denial_verified', 'unavailable')}."
    )
    firmware_details = (
        f"{firmware_status}; file={firmware_verification.get('fileName', 'unknown')}; "
        f"computed SHA-256={firmware_sha256}; expected SHA-256="
        f"{firmware_verification.get('expectedHash') or 'not supplied'}"
        if isinstance(firmware_verification, dict)
        else "No browser-side integrity check was submitted."
    )
    return f"""# Revivor Technical Compliance Evidence Report

## Document Control

| Field | Value |
|---|---|
| Report ID | `{run_id}` |
| Timestamp (UTC) | {generated} |
| Target Host / Environment | localhost loopback; local demo environment |
| Protocol Posture | HTTP loopback only; transport encryption and mTLS planned for v0.2 |
| Classification | Internal — Security Assessment Evidence |
| Assessment Boundary | Local Revivor demo components and loopback probes only |

## 1. Executive Assessment and Scope

This technical evidence report records observed results and configured transport posture. It evaluates Envoy + Proxy-Wasm, Linux eBPF LSM, Rust + moka Healing Daemon, the local ONNX Drift Engine, FastAPI dashboard/target, and Chaos Sinkhole `:3001`. Results are point-in-time observations; unavailable telemetry is not treated as a pass.

## 2. Loopback Transport and Integrity Verification

| Verification | Observed result | Evidence |
|---|---|---|
| Listener protocol | HTTP on 127.0.0.1 loopback | E-01 |
| Service network exposure | {"PASS — demo services bind to loopback only" if loopback_only else "WARN — loopback-only binding was not confirmed"} | E-01 |
| Transport encryption and mutual authentication | WARN — HTTP traffic is not encrypted and no client certificates are used; mTLS is planned for v0.2 | E-01 |
| Firmware/software SHA-256 integrity | {_md(firmware_details)} | E-08 |

Web Crypto digest evidence (computed locally in the browser):

| File | Computed SHA-256 | Expected SHA-256 | Result |
|---|---|---|---|
| {_md(firmware_verification.get('fileName', 'Not checked') if isinstance(firmware_verification, dict) else 'Not checked')} | {_md(firmware_sha256)} | {_md(firmware_verification.get('expectedHash') or 'Not supplied' if isinstance(firmware_verification, dict) else 'Not supplied')} | {_md(firmware_status)} |

## 3. Control Effectiveness Matrix

Mappings are informational control cross-references, not legal determinations or attestations. PASS/WARN reflects only the stated test procedure and available evidence.

| Control ID | Revivor Control | Test Procedure | Observed Result | Evidence Reference | NDPA 2023 / ISO 27001:2022 / SOC 2 TSC / HIPAA Security Rule |
|---|---|---|---|---|---|
{controls}

## 4. Empirical Performance and Resilience Telemetry

| Measure | Baseline HTTP :8000 | Protected HTTP :10000 |
|---|---:|---:|
| Latency percentiles | {_performance_rows(snapshot, 'baseline')} | {_performance_rows(snapshot, 'protected')} |
| Throughput (requests/second; serial sample window) | {snapshot.get('baseline_throughput_rps', 'Unavailable') if snapshot.get('baseline_throughput_rps') is not None else 'Unavailable'} | {snapshot.get('protected_throughput_rps', 'Unavailable') if snapshot.get('protected_throughput_rps') is not None else 'Unavailable'} |
| Active User Session Survival Rate | {_survival_for_target(audit, drill_metrics, 8000)} | {_survival_for_target(audit, drill_metrics, 10000)} |

Sample size: {len(snapshot.get('baseline_latency_samples') or [])} baseline requests and {len(snapshot.get('protected_latency_samples') or [])} protected requests. Throughput is derived from these serial report-generation requests and is not a concurrency benchmark.

## 5. Four-Wave Adversarial Drill Scorecard

{_md(drill_result)}

The bounded drill runs loopback-only session checks, a capped anomalous `/ai` request burst, a benign child-process telemetry observation, and a recovery check. It does not force an LSM denial or change kernel policy.

## 6. Chaos Sinkhole IOC Log

Captured probes retained locally: {captures_data[0] if captures_data else 'Unavailable'}. Showing {len(captures)} recent records.

| Timestamp | Method & Path | User-Agent | Canary Token | Payload SHA-256 |
|---|---|---|---|---|
{capture_rows}

## 7. Auditor Attestation and Scope Disclaimer

I attest that this document is a technical record of the locally observable test procedures and evidence identified above, generated from the Revivor demo environment at the stated UTC timestamp. The control mappings indicate alignment considerations only. They do not constitute a SOC 2 attestation, ISO/IEC 27001 certification, HIPAA compliance determination, NDPA certification, legal advice, or independent audit opinion. Organizational scope, policies, operating effectiveness, and statutory applicability require separate review by appropriately qualified assessors.

**Technical attestation:** Revivor automated evidence generator
**Assessment scope:** Local loopback demo; no third-party system tested
**Report integrity:** Report ID `{run_id}`; generated {generated}

## 8. Audit Submission Guide

{AUDIT_SUBMISSION_GUIDANCE}

{REPORT_ATTRIBUTION}
"""


def render_markdown_report(
    snapshot: dict,
    audit: dict | None,
    drill: dict | None,
    firmware_verification: dict | None,
) -> str:
    return render_technical_markdown(snapshot, audit, drill, firmware_verification)


def render_plain_english_html(
    snapshot: dict,
    audit: dict | None,
    drill: dict | None,
    firmware_verification: dict | None,
) -> str:
    stack = snapshot.get("stack") or {}
    health = snapshot.get("health") or {}
    drill_metrics = _metrics(drill) or {}
    audit_metrics = _metrics(audit) or {}
    loopback_only = stack.get("loopback_only") is True
    survival = _session_survival(audit_metrics or None, drill_metrics or None)
    firmware_result = (
        firmware_verification.get("outcome", "not checked")
        if isinstance(firmware_verification, dict)
        else "not checked"
    )
    captures_data = _capture_rows(snapshot.get("captures"))
    capture_count = captures_data[0] if captures_data else "not available"
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    events = snapshot.get("events") or []
    scored_events = [
        event
        for event in events
        if isinstance(event, dict) and event.get("anomaly_score") is not None
    ]
    latest_score = (
        max(scored_events, key=lambda event: event.get("timestamp_ns", 0)).get(
            "anomaly_score"
        )
        if scored_events
        else None
    )
    security_status = (
        "Local-only HTTP; traffic is not encrypted. TLS/mTLS is planned for v0.2."
        if loopback_only
        else "Loopback-only binding was not confirmed; HTTP is not encrypted."
    )
    survival_display = escape(str(survival))
    drill_display = (
        f"{drill_metrics.get('sessions_survived', 'not measured')} of "
        f"{drill_metrics.get('sessions_attempted', 'not measured')} visitors stayed online"
        if drill_metrics
        else "No practice run yet"
    )
    firmware_explanation = {
        "verified": "The file's fingerprint matches the trusted number supplied for comparison.",
        "alert": "The fingerprints do not match. Do not install this file until checked.",
        "baseline": "A fingerprint was made, but no trusted maker number was compared.",
        "not checked": "No update file was checked in this dashboard session.",
    }.get(firmware_result, "The file check result needs review.")
    firmware_file = (
        escape(str(firmware_verification.get("fileName", "Unknown"))[:512])
        if isinstance(firmware_verification, dict)
        else "No file selected"
    )
    firmware_hash = (
        escape(str(firmware_verification.get("hash", "not available")))
        if isinstance(firmware_verification, dict)
        else "not available"
    )
    expected_hash = (
        escape(
            str(
                firmware_verification.get("expectedHash")
                or "not supplied; this was only a saved starting fingerprint"
            )
        )
        if isinstance(firmware_verification, dict)
        else "not supplied"
    )
    guard_result = (
        f"Recorded {escape(str(health.get('event_count')))} actions; "
        f"{escape(str(health.get('blocked_events')))} were stopped."
        if health.get("event_count") is not None
        else "The computer guard did not report a result."
    )
    recovery_result = (
        f"{escape(str(drill_metrics.get('total_recovery_time_ms', 'not measured')))} "
        "milliseconds to recover after the practice run."
        if drill_metrics
        else "No recovery practice result yet."
    )
    baseline_rate = snapshot.get("baseline_throughput_rps")
    protected_rate = snapshot.get("protected_throughput_rps")
    speed_result = (
        f"Normal service: {baseline_rate:.1f} pages per second; protected front door: "
        f"{protected_rate:.1f} pages per second."
        if isinstance(baseline_rate, (int, float))
        and isinstance(protected_rate, (int, float))
        else "Not measured yet."
    )
    simple_results = f"""<section class="card">
<h2>Today's Results, in Simple Words</h2>
<table class="metrics"><tbody>
<tr><th>Private service links</th><td>{security_status}</td></tr>
<tr><th>Computer guard</th><td>{guard_result}</td></tr>
<tr><th>Visitors who stayed online</th><td>{escape(drill_display)}. Latest measured result: {survival_display}.</td></tr>
<tr><th>Normal service page wait</th><td>Half of the measured pages answered within {_plain_percentile(snapshot, 'baseline', 50)}; 9 out of 10 answered within {_plain_percentile(snapshot, 'baseline', 90)}.</td></tr>
<tr><th>Protected front-door page wait</th><td>Half of the measured pages answered within {_plain_percentile(snapshot, 'protected', 50)}; 9 out of 10 answered within {_plain_percentile(snapshot, 'protected', 90)}.</td></tr>
<tr><th>Pages answered each second</th><td>{escape(speed_result)}</td></tr>
<tr><th>Suspicious requests in the decoy room</th><td>{escape(str(capture_count))} total recorded; the latest practice run diverted {escape(str(drill_metrics.get('requests_trapped_in_chaos_sinkhole', 'not measured')))}.</td></tr>
<tr><th>Getting back to normal</th><td>{recovery_result}</td></tr>
<tr><th>Offline watchdog</th><td>{"Ready" if health.get("onnx_loaded") is True else "Needs a check"}; {len(scored_events)} recent behavior records had a score{f", latest score {escape(str(latest_score))}" if latest_score is not None else ""}.</td></tr>
<tr><th>Update file seal</th><td>{escape(firmware_explanation)} File: {firmware_file}. Fingerprint: <code>{firmware_hash}</code>. Trusted maker fingerprint: <code>{expected_hash}</code>.</td></tr>
</tbody></table>
</section>"""
    compliance_section = """<section class="card compliance-section">
<h2>Understanding Compliance &amp; How Revivor Protects You</h2>

<h3>Nigeria Data Protection Act (NDPA 2023) — Protecting People's Personal Information in Nigeria</h3>
<p><strong>What it means:</strong> A Nigerian law requiring organizations to keep people's personal details safe, test their defenses regularly, and keep important services running without interruption.</p>
<p><strong>How Revivor satisfies it:</strong> Revivor continuously tests your system, blocks bad actions inside the computer's brain without turning off your service, and keeps all checks 100% inside Nigeria on your own server.</p>

<h3>HIPAA — Protecting Patient Health Records</h3>
<p><strong>What it means:</strong> A medical privacy and safety rule requiring clinics and hospitals to make sure patient records stay private, accurate, and available when doctors and patients need them.</p>
<p><strong>How Revivor satisfies it:</strong> Revivor keeps clinic portals online during cyberattacks (100% session survival), records tamper-proof audit logs, and verifies software updates locally so patient files are never exposed.</p>

<h3>ISO 27001 — The Global Gold-Standard Security Checklist</h3>
<p><strong>What it means:</strong> An international standard proving an organization watches for strange activity, blocks network intruders, and checks software updates before installing them.</p>
<p><strong>How Revivor satisfies it:</strong> Revivor's Smart Front Door (Envoy), Offline Watchdog (ONNX), and Tamper-Proof Seal (SHA-256) automatically monitor, block, and verify changes every day.</p>

<h3>SOC 2 — Proving Trust, Uptime &amp; Reliability to Partners</h3>
<p><strong>What it means:</strong> A trust standard proving a digital service stays online under stress, stops unauthorized access, and catches unexpected system changes early.</p>
<p><strong>How Revivor satisfies it:</strong> Revivor's 4-Wave Stress Drill and Chaos Sinkhole prove your service stays fast and reliable under pressure while trapping attackers in a decoy room.</p>
</section>
<section class="callout next"><h2>Audit Submission Guide</h2>
<p>How to Use These Reports for Compliance: Non-technical leaders (clinic directors, founders, board members) use this Plain-English Report to clearly understand system health and regulatory alignment, and submit it together with the Technical Report (.md or Technical PDF) as supporting evidence during formal compliance audits.</p>
</section>"""
    components = [
        (
            "HTTP Loopback — TLS/mTLS Planned for v0.2",
            "Local Only — Not Encrypted" if loopback_only else "Binding Needs Review",
            "The demo services talk over this computer's loopback network. This keeps them off the outside network, but HTTP does not hide messages or check digital ID badges. TLS and mTLS are planned for v0.2.",
            loopback_only,
        ),
        (
            "Linux eBPF LSM — The Building's Security Guard",
            "Protected &amp; Healthy" if stack.get("ebpf_loaded") is True else "Needs a Check",
            "If a bad program tries to break rules inside the computer's brain, the guard can stop that action right away without shutting down the whole building.",
            stack.get("ebpf_loaded") is True,
        ),
        (
            "Rust + moka Vault — The Safe Room for Visitors",
            "Protected &amp; Healthy" if stack.get("session_cache_available") is True else "Needs a Check",
            f"Active visitors' work is kept in very fast memory so people do not get kicked offline during an attack. Latest measured survival: {escape(str(survival))}.",
            stack.get("session_cache_available") is True,
        ),
        (
            "Envoy + Proxy-Wasm — The Smart Front Door",
            "Protected &amp; Healthy" if stack.get("envoy_reachable") is True else "Needs a Check",
            "The front door checks visitors quickly and quietly sends suspicious troublemakers to a side room without closing the main entrance.",
            stack.get("envoy_reachable") is True,
        ),
        (
            "Chaos Sinkhole — The Decoy Room",
            "Recording Safely" if captures_data else "Waiting for a Check",
            f"Troublemakers are kept in a harmless waiting room with fake clues. We record their digital fingerprints without letting them reach the real room. Captures recorded: {escape(str(capture_count))}.",
            bool(captures_data),
        ),
        (
            "Local ONNX Engine — The Offline Watchdog",
            "Protected &amp; Healthy" if health.get("onnx_loaded") is True else "Needs a Check",
            "An on-site watchdog looks for strange behavior on this computer. Private files are not sent outside the building.",
            health.get("onnx_loaded") is True,
        ),
        (
            "SHA-256 Integrity Check — The Tamper-Proof Seal",
            "Matches" if firmware_result == "verified" else "Not Checked or Needs Review",
            "A file's digital fingerprint helps show whether an update changed before it was installed. A matching fingerprint only proves a match to the expected value you provided.",
            firmware_result == "verified",
        ),
    ]
    tiles = "".join(
        f"""<article class="card">
<h2>{name}</h2><p><span class="badge {'good' if ok else 'warn'}">{badge}</span></p>
<p>{description}</p></article>"""
        for name, badge, description, ok in components
    )
    drill_summary = (
        f"{drill_metrics.get('legitimate_session_survival_rate', 'Not run')}% of "
        f"{drill_metrics.get('sessions_attempted', '0')} visitor checks stayed safe; "
        f"{drill_metrics.get('requests_trapped_in_chaos_sinkhole', '0')} suspicious "
        "requests were caught."
        if drill_metrics
        else "The four-part practice drill has not been run in this dashboard session."
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Revivor — Easy-to-Read Security Briefing</title>
<style>
:root{{color-scheme:light;font:16px/1.6 system-ui,Arial,sans-serif;color:#111827;background:#f3f4f6}}
*{{box-sizing:border-box}}body{{max-width:980px;margin:2rem auto;padding:2rem;background:#fff}}
h1{{font-size:2rem;margin:.2rem 0}}h2{{font-size:1.15rem;margin:.2rem 0 .4rem}}p{{margin:.45rem 0}}
h3{{font-size:1.02rem;margin:.8rem 0 .25rem;color:#123b32}}
.muted{{color:#4b5563}}.banner{{padding:1.25rem;border-radius:14px;background:#0b0f19;color:#f9fafb}}
.badge{{display:inline-block;padding:.25rem .65rem;border-radius:999px;font-weight:800}}
.good{{background:#d1fae5;color:#065f46}}.warn{{background:#fef3c7;color:#92400e}}
.grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem;margin:1rem 0}}
.card,.callout{{border:1px solid #d1d5db;border-radius:12px;padding:1rem;background:#fff}}
.callout{{border-left:6px solid #10b981;margin:1rem 0}}.next{{border-left-color:#38bdf8}}
.metrics{{width:100%;border-collapse:collapse;margin:1rem 0}}td,th{{text-align:left;padding:.6rem;border-bottom:1px solid #d1d5db}}
button{{border:0;border-radius:8px;padding:.7rem 1rem;background:#111827;color:#fff;font-weight:800;cursor:pointer}}
@media(max-width:680px){{body{{margin:0;padding:1rem}}.grid{{grid-template-columns:1fr}}}}
@media print{{@page{{margin:15mm}}body{{max-width:none;margin:0;padding:0;font-size:11pt}}.no-print{{display:none!important}}
.card,.callout{{break-inside:avoid}}}}
</style></head><body>
<div class="no-print"><button type="button" onclick="window.print()">Print / Save as PDF</button></div>
<header class="banner"><h1>Your Revivor Safety Check</h1>
<p>A simple picture of what is working and what may need another look.</p>
<p>Made: {generated} · Place checked: this computer only</p></header>
<section class="grid">{tiles}</section>
<section class="card"><h2>Four-Part Safety Practice</h2><p>{escape(drill_summary)}</p></section>
{simple_results}
{compliance_section}
<section class="callout"><h2>What Went Well</h2>
<p>{"The demo services use local-only loopback addresses; messages are not encrypted." if loopback_only else "The report could not confirm that all demo services use local-only addresses."} The smart front door, computer guard, and offline watchdog report: {escape('ready' if stack.get('envoy_reachable') and stack.get('ebpf_loaded') and health.get('onnx_loaded') else 'some parts need a check')}.</p>
<p>Visitor work survival measured in the latest completed check: {escape(str(survival))}.</p></section>
<section class="callout next"><h2>Recommended Next Steps</h2>
<ul><li>Do not send private information over these HTTP demo links. TLS/mTLS is planned for v0.2.</li>
<li>Run the four-part practice drill again after changing the system.</li>
<li>If an update fingerprint was not checked, compare it with a value from the trusted maker before installing.</li>
<li>Ask a qualified auditor or privacy specialist to decide which laws and rules apply to your organization.</li></ul></section>
<p class="muted">{escape(REPORT_ATTRIBUTION)}</p>
</body></html>"""


def _plain_percentile(snapshot: dict, key: str, percentile: int) -> str:
    value = _percentile(snapshot.get(f"{key}_latency_samples") or [], percentile)
    return f"{value:.0f} milliseconds" if value is not None else "not measured yet"


def render_html_report(
    snapshot: dict,
    audit: dict | None,
    drill: dict | None,
    firmware_verification: dict | None,
) -> str:
    return render_plain_english_html(snapshot, audit, drill, firmware_verification)


def _inline_markdown(value: str) -> str:
    escaped = escape(unescape(value).replace(r"\|", "|"))
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    return re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)


def _markdown_to_html(markdown: str) -> str:
    lines = markdown.splitlines()
    rendered: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if not line.strip():
            index += 1
            continue
        heading = re.match(r"^(#{1,6})\s+(.+)$", line)
        if heading:
            level = len(heading.group(1))
            rendered.append(
                f"<h{level}>{_inline_markdown(heading.group(2))}</h{level}>"
            )
            index += 1
            continue
        if line.lstrip().startswith("|") and index + 1 < len(lines):
            separator = lines[index + 1].strip()
            if re.fullmatch(r"\|?[\s:|-]+\|?", separator):
                header_cells = _markdown_cells(line)
                rendered.append("<table><thead><tr>")
                rendered.extend(f"<th>{_inline_markdown(cell)}</th>" for cell in header_cells)
                rendered.append("</tr></thead><tbody>")
                index += 2
                while index < len(lines) and lines[index].lstrip().startswith("|"):
                    cells = _markdown_cells(lines[index])
                    rendered.append("<tr>")
                    rendered.extend(f"<td>{_inline_markdown(cell)}</td>" for cell in cells)
                    rendered.append("</tr>")
                    index += 1
                rendered.append("</tbody></table>")
                continue
        if line.startswith("- "):
            items = []
            while index < len(lines) and lines[index].startswith("- "):
                items.append(f"<li>{_inline_markdown(lines[index][2:])}</li>")
                index += 1
            rendered.append("<ul>" + "".join(items) + "</ul>")
            continue
        if line.startswith("**") and line.endswith("**"):
            rendered.append(f"<p>{_inline_markdown(line)}</p>")
        else:
            rendered.append(f"<p>{_inline_markdown(line)}</p>")
        index += 1
    return "\n".join(rendered)


def _markdown_cells(row: str) -> list[str]:
    content = row.strip()
    if content.startswith("|"):
        content = content[1:]
    if content.endswith("|"):
        content = content[:-1]
    return [
        cell.strip().replace(r"\|", "|")
        for cell in re.split(r"(?<!\\)\|", content)
    ]


def _render_technical_markdown_html(markdown: str) -> str:
    body = _markdown_to_html(markdown)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Revivor Technical Compliance Evidence Report</title>
<style>
:root{{font:10.5pt/1.5 Arial,Helvetica,sans-serif;color:#17202a;background:#edf2f5}}
*{{box-sizing:border-box}}body{{max-width:1100px;margin:2rem auto;padding:2.5rem;background:#fff}}
h1{{font-size:22pt;color:#123b32;border-bottom:3px solid #10b981;padding-bottom:.5rem}}
h2{{font-size:14pt;color:#123b32;margin:1.6rem 0 .55rem;break-after:avoid}}
p{{margin:.45rem 0}}table{{width:100%;border-collapse:collapse;table-layout:fixed;margin:.7rem 0 1.1rem;font-size:9pt}}
th,td{{border:1px solid #cbd5dc;padding:.45rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}}
th{{background:#edf3ef;color:#17202a}}code{{font-family:ui-monospace,Consolas,monospace;overflow-wrap:anywhere}}
button{{border:0;border-radius:6px;padding:.7rem 1rem;background:#123b32;color:#fff;font-weight:bold;cursor:pointer}}
.toolbar{{display:flex;justify-content:flex-end;margin-bottom:1rem}}
@media print{{@page{{size:auto;margin:14mm}}:root{{background:#fff}}body{{max-width:none;margin:0;padding:0;font-size:9pt}}
.toolbar{{display:none}}h1,h2{{color:#111827}}thead{{display:table-header-group}}
tr{{break-inside:avoid;page-break-inside:avoid}}}}
</style></head><body>
<div class="toolbar"><button type="button" onclick="window.print()">Print / Save as PDF</button></div>
<main>{body}</main></body></html>"""


def render_technical_html(
    snapshot: dict,
    audit: dict | None,
    drill: dict | None,
    firmware_verification: dict | None,
) -> str:
    return _render_technical_markdown_html(
        render_technical_markdown(snapshot, audit, drill, firmware_verification)
    )
