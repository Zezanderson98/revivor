import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

from fastapi.testclient import TestClient

import app as dashboard_app
from audit_engine import AuditEngine


def make_stack(*, envoy_reachable: bool = True) -> dict:
    return {
        "health": {
            "ebpf_loaded": True,
            "onnx_loaded": True,
            "model_version": "sha256:test-model",
            "blocked_events": 1,
        },
        "events": [
            {
                "timestamp_ns": 10,
                "pid": 101,
                "tgid": 101,
                "kind": "exec",
                "action": "blocked",
            }
        ],
        "rules": {
            "revision": 1,
            "rules": [
                {
                    "id": "quarantine-ai",
                    "path_prefix": "/ai",
                    "action": "reroute",
                    "target": "quarantine",
                }
            ],
        },
        "session_cache": True,
        "envoy_reachable": envoy_reachable,
    }


class AuditEngineTests(unittest.TestCase):
    def test_sinkhole_report_fetch_requests_the_latest_100_captures(self) -> None:
        payload = {"total": 123, "captures": [{"canary_token": "canary-test"}]}
        response = Mock()
        response.json.return_value = payload
        client = AsyncMock()
        client.get.return_value = response

        result = asyncio.run(AuditEngine()._query_sinkhole_captures(client))

        self.assertEqual(result, payload)
        client.get.assert_awaited_once_with(
            "http://127.0.0.1:3001/api/captures",
            params={"limit": 100},
            timeout=2.0,
        )

    def test_new_lsm_denials_excludes_preexisting_events(self) -> None:
        engine = AuditEngine()
        before = make_stack()
        after = make_stack()
        after["health"]["blocked_events"] = 2
        after["events"].append(
            {
                "timestamp_ns": 20,
                "pid": 202,
                "tgid": 202,
                "kind": "exec",
                "action": "blocked",
            }
        )

        self.assertEqual(engine._new_lsm_denials(before, after), 1)

    def test_direct_target_is_not_reported_as_protected(self) -> None:
        engine = AuditEngine()
        stack = engine._stack_summary(make_stack())
        metrics = {
            "stack_status": stack,
            "full_stack_active": False,
            "protected_target": False,
            "session_survival_rate": 100.0,
            "response_latency_ms": 4.0,
            "exploits_blocked": 0,
            "envoy_403_count": 0,
            "quarantine_reroute_count": 0,
            "ebpf_lsm_denials": 0,
            "other_probe_refusals": 0,
            "drift_detected": False,
            "successful_session_requests": 12,
            "session_request_count": 12,
            "drift_details": [],
            "http_status": 200,
        }

        report = engine._markdown_report(metrics, "http://127.0.0.1:8000")

        self.assertIn("direct or custom-target baseline", report)
        self.assertIn("Envoy Proxy-Wasm Active Rules", report)
        self.assertIn("sha256:test-model", report)

    def test_stack_summary_reports_loopback_http_posture(self) -> None:
        engine = AuditEngine()
        stack = engine._stack_summary(make_stack())
        self.assertEqual(
            stack["transport_posture"], "HTTP loopback; mTLS planned for v0.2"
        )
        self.assertTrue(stack["full_stack_active"])

    def test_html_report_is_self_contained_and_includes_audit_evidence(self) -> None:
        engine = AuditEngine()
        metrics = {
            "session_survival_rate": 91.7,
            "response_latency_ms": 4.0,
            "exploits_blocked": 1,
            "envoy_403_count": 1,
            "quarantine_reroute_count": 0,
            "ebpf_lsm_denials": 0,
            "other_probe_refusals": 0,
            "drift_detected": False,
            "drift_details": [],
            "successful_session_requests": 11,
            "session_request_count": 12,
            "http_status": 200,
            "full_stack_active": False,
            "protected_target": False,
            "stack_status": engine._stack_summary(make_stack()),
        }

        report = engine._html_report(metrics, "http://127.0.0.1:8000")

        self.assertIn('onclick="window.print()"', report)
        self.assertIn("@media print", report)
        self.assertIn("91.7%", report)
        self.assertIn("sha256:test-model", report)
        self.assertIn("quarantine-ai", report)
        self.assertIn("/ai", report)
        self.assertIn("reroute", report)
        self.assertIn('id="firmware-integrity"', report)
        self.assertIn("No firmware file was checked in this dashboard session.", report)
        self.assertNotIn("<link", report)
        self.assertNotIn("<script", report)

    def test_both_report_formats_include_live_sinkhole_captures(self) -> None:
        engine = AuditEngine()
        stack = engine._stack_summary(make_stack())
        metrics = {
            "session_survival_rate": 91.7,
            "response_latency_ms": 4.0,
            "exploits_blocked": 1,
            "envoy_403_count": 1,
            "quarantine_reroute_count": 0,
            "ebpf_lsm_denials": 0,
            "other_probe_refusals": 0,
            "drift_detected": False,
            "drift_details": [],
            "successful_session_requests": 11,
            "session_request_count": 12,
            "http_status": 200,
            "full_stack_active": False,
            "protected_target": False,
            "stack_status": stack,
        }
        captures = {
            "total": 123,
            "captures": [
                {
                    "timestamp": "2026-12-23T04:00:00+00:00",
                    "method": "POST",
                    "source_path": "/ai/report-probe",
                    "user_agent": "audit | <client>",
                    "canary_token": "canary-report-test",
                    "body_sha256": "abc123",
                }
            ],
        }

        markdown = engine._markdown_report(
            metrics, "http://127.0.0.1:10000", captures
        )
        html_report = engine._html_report(
            metrics, "http://127.0.0.1:10000", captures
        )

        for expected in (
            "Chaos Sinkhole Live Captures",
            "POST /ai/report-probe",
            "canary-report-test",
            "abc123",
        ):
            self.assertIn(expected, markdown)
            self.assertIn(expected, html_report)
        self.assertIn("**Total Requests Trapped in Sinkhole:** 123", markdown)
        self.assertIn("<strong>Total Requests Trapped in Sinkhole:</strong> 123", html_report)
        self.assertIn("audit \\| &lt;client&gt;", markdown)
        self.assertIn("audit | &lt;client&gt;", html_report)

    def test_html_report_endpoint_downloads_named_compliance_report(self) -> None:
        class ReportEngine:
            @staticmethod
            def get_status(run_id: str) -> dict:
                return {"reports": {"html": "<!doctype html><html></html>"}}

        with tempfile.TemporaryDirectory() as directory:
            manifest_path = Path(directory) / "integrity_manifest.json"
            with patch.object(
                dashboard_app, "INTEGRITY_MANIFEST_PATH", manifest_path
            ):
                with patch.object(dashboard_app, "engine", ReportEngine()):
                    with TestClient(dashboard_app.app) as client:
                        response = client.get("/api/audit/test-run/report.html")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.headers["content-disposition"],
            "attachment; filename=revivor_compliance_report.html",
        )
        self.assertIn("<!doctype html>", response.text)