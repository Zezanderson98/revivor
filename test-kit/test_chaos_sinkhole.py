from __future__ import annotations

import asyncio
import hashlib
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
from fastapi.testclient import TestClient

import app as dashboard_app
import chaos_drill
import quarantine_server


class ChaosSinkholeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=quarantine_server.app),
            base_url="http://sinkhole.test",
        )

    async def asyncTearDown(self) -> None:
        await self.client.aclose()

    async def test_response_has_unique_canary_and_decoy_status(self) -> None:
        with patch.object(quarantine_server, "_apply_tarpit_delay", new=AsyncMock()):
            first = await self.client.get("/ai/one")
            second = await self.client.get("/ai/two")

        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.headers["x-revivor-quarantine"], "true")
        self.assertEqual(first.json()["status"], "accepted")
        self.assertEqual(first.json()["decoy_status"], "queued_for_review")
        self.assertNotEqual(first.json()["canary_token"], second.json()["canary_token"])

    async def test_capture_records_body_hash_and_request_metadata(self) -> None:
        body = b'{"probe":"benign"}'
        before = (await self.client.get("/api/captures")).json()["total"]
        with patch.object(quarantine_server, "_apply_tarpit_delay", new=AsyncMock()):
            response = await self.client.post(
                "/ai/capture-check",
                content=body,
                headers={"User-Agent": "chaos-test/1.0"},
            )
            telemetry = await self.client.get("/api/captures")

        self.assertEqual(response.status_code, 200)
        capture = telemetry.json()["captures"][0]
        self.assertEqual(telemetry.json()["total"], before + 1)
        self.assertEqual(capture["source_path"], "/ai/capture-check")
        self.assertEqual(capture["method"], "POST")
        self.assertEqual(capture["user_agent"], "chaos-test/1.0")
        self.assertEqual(capture["body_sha256"], hashlib.sha256(body).hexdigest())
        self.assertEqual(capture["canary_token"], response.json()["canary_token"])
        self.assertFalse(capture["body_truncated"])
        self.assertTrue(capture["timestamp"])

    async def test_tarpit_uses_configured_async_delay(self) -> None:
        with (
            patch.object(quarantine_server, "TARPIT_DELAY_SECONDS", 0.75),
            patch("quarantine_server.asyncio.sleep", new_callable=AsyncMock) as sleep,
        ):
            await quarantine_server._apply_tarpit_delay()

        sleep.assert_awaited_once_with(0.75)

    async def test_tarpit_yields_to_other_requests(self) -> None:
        active = 0
        max_active = 0

        async def yielding_delay() -> None:
            nonlocal active, max_active
            active += 1
            max_active = max(max_active, active)
            await asyncio.sleep(0)
            active -= 1

        with patch.object(
            quarantine_server, "_apply_tarpit_delay", new=yielding_delay
        ):
            responses = await asyncio.gather(
                self.client.get("/ai/concurrent/one"),
                self.client.get("/ai/concurrent/two"),
            )

        self.assertEqual([response.status_code for response in responses], [200, 200])
        self.assertEqual(max_active, 2)


class ChaosDrillReportTests(unittest.TestCase):
    def test_compliance_exports_include_the_four_scorecard_metrics(self) -> None:
        metrics = {
            "legitimate_session_survival_rate": 98.0,
            "sessions_survived": 49,
            "sessions_attempted": 50,
            "ebpf_syscalls_blocked": 0,
            "requests_trapped_in_chaos_sinkhole": 3,
            "total_recovery_time_ms": 4.5,
            "normal_requests_succeeded": 50,
            "normal_requests_attempted": 51,
            "edge_requests_sent": 40,
            "marked_quarantine_responses": 3,
            "onnx_scored_events": 2,
            "kernel_probe": {
                "event_observed": True,
                "denial_verified": False,
                "parent_alive": True,
                "status": "safe_child_succeeded",
            },
            "drill_duration_ms": 1000.0,
        }
        captures = {
            "total": 123,
            "captures": [
                {
                    "timestamp": "2026-12-23T04:00:00+00:00",
                    "method": "POST",
                    "source_path": "/ai/report-probe",
                    "user_agent": "audit-client/1.0",
                    "canary_token": "canary-report-test",
                    "body_sha256": "abc123",
                }
            ],
        }

        markdown = chaos_drill._markdown_report(metrics, captures)
        html_report = chaos_drill._html_report(metrics, captures)

        for label in (
            "Legitimate Session Survival Rate",
            "eBPF Syscalls Blocked",
            "Requests Trapped in Chaos Sinkhole",
            "Total Recovery Time",
        ):
            self.assertIn(label, markdown)
            self.assertIn(label, html_report)
        self.assertIn("does not change kernel policy", markdown)
        self.assertIn("does not change kernel policy", html_report)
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

    def test_dashboard_exposes_drill_trigger_and_capture_table(self) -> None:
        with TestClient(dashboard_app.app) as client:
            response = client.get("/dashboard")

        self.assertEqual(response.status_code, 200)
        self.assertIn("Run Extreme Chaos Drill", response.text)
        self.assertIn("Chaos Sinkhole Captures", response.text)
        self.assertIn("Download Sinkhole Logs (.json)", response.text)

    def test_sinkhole_capture_api_forwards_export_limit(self) -> None:
        payload = {"total": 123, "captures": [{"canary_token": "canary-test"}]}

        class CaptureResponse:
            @staticmethod
            def raise_for_status() -> None:
                return None

            @staticmethod
            def json() -> dict:
                return payload

        class CaptureClient:
            params: dict | None = None

            async def __aenter__(self) -> "CaptureClient":
                return self

            async def __aexit__(self, *_args: object) -> None:
                return None

            async def get(self, _url: str, *, params: dict) -> CaptureResponse:
                self.params = params
                return CaptureResponse()

        capture_client = CaptureClient()
        fake_httpx = SimpleNamespace(
            AsyncClient=lambda **_kwargs: capture_client
        )
        with patch.object(dashboard_app, "httpx", fake_httpx):
            with TestClient(dashboard_app.app) as client:
                response = client.get("/api/chaos-sinkhole/captures?limit=100")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), payload)
        self.assertEqual(capture_client.params, {"limit": 100})

    def test_drill_report_endpoints_download_markdown_and_html(self) -> None:
        class ReportStub:
            @staticmethod
            def get_report(_run_id: str, report_type: str) -> str:
                return "scorecard" if report_type == "markdown" else "<html>scorecard</html>"

            @staticmethod
            def get_status(_run_id: str) -> dict:
                return {"status": "complete"}

        with patch.object(dashboard_app, "chaos_drill", ReportStub()):
            with TestClient(dashboard_app.app) as client:
                markdown = client.get("/api/chaos-drill/test/report.md")
                html_report = client.get("/api/chaos-drill/test/report.html")

        self.assertEqual(markdown.status_code, 200)
        self.assertEqual(html_report.status_code, 200)
        self.assertIn(
            "filename=revivor_chaos_drill_report.md",
            markdown.headers["content-disposition"],
        )
        self.assertIn(
            "filename=revivor_chaos_drill_report.html",
            html_report.headers["content-disposition"],
        )
