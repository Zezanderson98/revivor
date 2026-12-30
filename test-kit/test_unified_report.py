from __future__ import annotations

import unittest
from html import unescape
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

import app as dashboard_app
from unified_report import (
    REPORT_ATTRIBUTION,
    render_html_report,
    render_markdown_report,
    render_technical_html,
)


class UnifiedReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.snapshot = {
            "stack": {
                "agent_available": True,
                "ebpf_loaded": True,
                "onnx_loaded": True,
                "model_version": "sha256:model-version",
                "session_cache_available": True,
                "envoy_reachable": True,
                "envoy_rule_count": 1,
                "transport_posture": "HTTP loopback; mTLS planned for v0.2",
                "loopback_only": True,
                "envoy_rules": [
                    {
                        "id": "quarantine-ai",
                        "action": "reroute",
                        "path_prefix": "/ai",
                        "target": "quarantine",
                    }
                ],
            },
            "health": {
                "blocked_events": 3,
                "event_count": 40,
                "onnx_loaded": True,
                "model_version": "sha256:model-version",
            },
            "events": [
                {
                    "timestamp_ns": 200,
                    "kind": "network",
                    "action": "observed",
                    "anomaly_score": 0.91,
                }
            ],
            "captures": {
                "total": 120,
                "captures": [
                    {
                        "timestamp": "2026-12-23T05:30:00+00:00",
                        "method": "POST",
                        "source_path": "/ai/captured",
                        "user_agent": "local-check",
                        "canary_token": "canary-123",
                        "body_sha256": "payload-sha256",
                    }
                ],
            },
            "baseline_latency_ms": 3.2,
            "protected_latency_ms": 4.7,
            "baseline_latency_samples": list(range(1, 21)),
            "protected_latency_samples": list(range(2, 22)),
            "baseline_throughput_rps": 50.0,
            "protected_throughput_rps": 45.0,
        }
        self.audit = {
            "id": "audit-1",
            "status": "complete",
            "metrics": {
                "session_survival_rate": 91.7,
                "successful_session_requests": 11,
                "session_request_count": 12,
                "drift_detected": True,
                "drift_details": ["Response body changed"],
            },
        }
        self.drill = {
            "id": "drill-1",
            "status": "complete",
            "metrics": {
                "legitimate_session_survival_rate": 98.0,
                "sessions_survived": 49,
                "sessions_attempted": 50,
                "edge_requests_sent": 40,
                "marked_quarantine_responses": 37,
                "requests_trapped_in_chaos_sinkhole": 37,
                "total_recovery_time_ms": 12.5,
                "normal_requests_succeeded": 51,
                "normal_requests_attempted": 51,
                "kernel_probe": {
                    "event_observed": True,
                    "denial_verified": False,
                    "parent_alive": True,
                },
            },
        }
        self.firmware = {
            "fileName": "firmware.bin",
            "fileSize": 4096,
            "hash": "computed-sha256",
            "expectedHash": "expected-sha256",
            "outcome": "verified",
            "checkedAt": "2026-12-23T05:30:00+00:00",
        }

    def test_markdown_and_html_include_full_stack_evidence(self) -> None:
        markdown = render_markdown_report(
            self.snapshot, self.audit, self.drill, self.firmware
        )
        html_report = render_html_report(
            self.snapshot, self.audit, self.drill, self.firmware
        )
        technical_html = render_technical_html(
            self.snapshot, self.audit, self.drill, self.firmware
        )
        visible_html = unescape(html_report)
        visible_technical_html = unescape(technical_html)

        for expected in (
            "Document Control",
            "Control Effectiveness Matrix",
            "NDPA 2023",
            "ISO/IEC 27001:2022",
            "SOC 2 TSC",
            "HIPAA Security Rule",
            "p50",
            "p90",
            "p95",
            "p99",
            "Canary Token",
            "payload-sha256",
            "Report ID",
            "Evidence Reference",
            "HTTP loopback only; transport encryption and mTLS planned for v0.2",
            "p50: 10.00 ms",
            "p90: 18.00 ms",
            "p95: 19.00 ms",
            "p99: 20.00 ms",
        ):
            self.assertIn(expected, markdown)

        for expected in (
            "HTTP Loopback — TLS/mTLS Planned for v0.2",
            "Local Only — Not Encrypted",
            "The Building's Security Guard",
            "The Safe Room for Visitors",
            "The Smart Front Door",
            "The Decoy Room",
            "The Offline Watchdog",
            "The Tamper-Proof Seal",
            "What Went Well",
            "Recommended Next Steps",
            "Today's Results, in Simple Words",
            "Private service links",
            "Normal service page wait",
            "Protected front-door page wait",
            "Update file seal",
            "Print / Save as PDF",
            "HTTP does not hide messages",
            "TLS and mTLS are planned for v0.2",
            "Understanding Compliance & How Revivor Protects You",
            "Nigeria Data Protection Act (NDPA 2023)",
            "Protecting People's Personal Information in Nigeria",
            "HIPAA",
            "Protecting Patient Health Records",
            "ISO 27001",
            "The Global Gold-Standard Security Checklist",
            "SOC 2",
            "Proving Trust, Uptime & Reliability to Partners",
            "How to Use These Reports for Compliance",
            "submit it together with the Technical Report",
            "@media print",
        ):
            self.assertIn(expected, visible_html)
        self.assertNotIn("HTTPS / mTLS Active", visible_html)
        self.assertNotIn("digital identity cards on its private links", visible_html)
        self.assertIn("POST /ai/captured", markdown)
        self.assertIn("canary-123", markdown)
        self.assertIn("firmware.bin", markdown)
        self.assertIn("expected-sha256", markdown)
        self.assertIn("A file's digital fingerprint", visible_html)
        self.assertIn(REPORT_ATTRIBUTION, markdown)
        self.assertIn("Audit Submission Guide", markdown)
        self.assertIn("submit it together with the Technical Report", markdown)
        self.assertIn(REPORT_ATTRIBUTION, visible_html)
        for expected in (
            "Document Control",
            "Executive Assessment and Scope",
            "Control Effectiveness Matrix",
            "Empirical Performance and Resilience Telemetry",
            "Four-Wave Adversarial Drill Scorecard",
            "Chaos Sinkhole IOC Log",
            "Web Crypto digest evidence",
            "payload-sha256",
            "@media print",
            "window.print()",
            REPORT_ATTRIBUTION,
        ):
            self.assertIn(expected, visible_technical_html)
        self.assertNotIn("computer-generated", visible_html.lower())
        self.assertNotIn("computer-generated", visible_technical_html.lower())

    def test_unified_report_endpoint_uses_latest_browser_run_ids(self) -> None:
        audit = {"id": "audit-1", "status": "complete"}
        drill = {"id": "drill-1", "status": "complete"}
        firmware = {"fileName": "firmware.bin", "outcome": "baseline"}
        generated = {"html": "<html>full stack</html>", "markdown": "# full stack"}
        generator = AsyncMock(return_value=generated)

        with (
            patch.object(dashboard_app.engine, "get_status", return_value=audit),
            patch.object(dashboard_app.chaos_drill, "get_status", return_value=drill),
            patch.object(dashboard_app, "generate_unified_report", generator),
            TestClient(dashboard_app.app) as client,
        ):
            response = client.post(
                "/api/unified-report",
                json={
                    "audit_run_id": "audit-1",
                    "chaos_run_id": "drill-1",
                    "firmware_verification": firmware,
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), generated)
        generator.assert_awaited_once_with(
            dashboard_app.engine, audit, drill, firmware
        )

    def test_technical_report_endpoint_returns_printable_auditor_html(self) -> None:
        generated = {
            "html": "<html>plain</html>",
            "markdown": "# Technical",
            "technical_html": "<html><style>@media print {}</style>technical</html>",
        }
        generator = AsyncMock(return_value=generated)

        with (
            patch.object(dashboard_app, "generate_unified_report", generator),
            TestClient(dashboard_app.app) as client,
        ):
            response = client.post(
                "/api/unified-report/technical.html",
                json={"firmware_verification": {"outcome": "baseline"}},
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn("@media print", response.text)
        self.assertIn("technical", response.text)
        self.assertIn("revivor_technical_compliance_report.html", response.headers["content-disposition"])
        generator.assert_awaited_once()

    def test_dashboard_has_prominent_full_stack_export_button(self) -> None:
        with TestClient(dashboard_app.app) as client:
            response = client.get("/dashboard")

        self.assertEqual(response.status_code, 200)
        self.assertIn("Complete Full-Stack Audit Report", response.text)
        self.assertIn("Download Technical Report (.md)", response.text)
        self.assertIn("Download / Print Technical PDF", response.text)
        self.assertIn("Download / Print Plain-English PDF", response.text)
        self.assertIn("Print Live Dashboard", response.text)
        self.assertIn("How to Use These Reports for Compliance", response.text)
