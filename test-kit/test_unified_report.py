from __future__ import annotations

import unittest
from html import unescape
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

import app as dashboard_app
from unified_report import render_html_report, render_markdown_report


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
        visible_html = unescape(html_report)

        for expected in (
            "Section 1 — Full-Stack Runtime Health & Session Resilience",
            "Linux eBPF LSM",
            "Observed -EPERM denials: 3",
            "Ring buffer events: 40",
            "Rust + moka Healing Agent",
            "Active User Session Survival Rate",
            "Envoy + Proxy-Wasm Edge",
            "Baseline :8000 latency",
            "Protected :10000 latency",
            "Local ONNX Engine",
            "sha256:model-version",
            "0.91",
            "Section 2 — Multi-Vector 4-Wave Adversarial Drill Scorecard",
            "37 marked quarantine responses",
            "Section 3 — Live Chaos Sinkhole (:3001) Threat Captures",
            "Total cumulative probes trapped",
            "POST /ai/captured",
            "canary-123",
            "payload-sha256",
            "Section 4 — Web Crypto Firmware & Update Integrity Verification",
            "firmware.bin",
            "expected-sha256",
            "Section 5 — Regulatory Alignment Summary",
            "Nigeria NDPA 2023",
            "ISO 27001",
            "SOC 2",
            "HIPAA",
        ):
            self.assertIn(expected, markdown)
            self.assertIn(expected, visible_html)

        self.assertIn("**Total cumulative probes trapped:** 120", markdown)
        self.assertIn(
            "<strong>Total cumulative probes trapped:</strong> 120", html_report
        )
        self.assertIn("Print / Save as PDF", html_report)
        self.assertIn("thead{display:table-header-group}", html_report)
        self.assertIn("tr{break-inside:avoid;page-break-inside:avoid}", html_report)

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

    def test_dashboard_has_prominent_full_stack_export_button(self) -> None:
        with TestClient(dashboard_app.app) as client:
            response = client.get("/dashboard")

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "Download Complete Full-Stack Audit Report", response.text
        )
