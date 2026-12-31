import asyncio
import hashlib
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi import HTTPException, Request
from pypdf import PdfReader

import app as dashboard_app
from gauntlet import (
    DEFAULT_BENCHMARK_REQUESTS,
    DEFAULT_SESSION_REQUESTS,
    MAX_CONCURRENCY,
    GauntletConfig,
    _digest_status,
    _benchmark_endpoint,
    _percentile,
    _render_scorecard_pdf,
    _benchmark_stage_name,
    _version_from_candidates,
)
from report_signing import verify_visible_content


def _request_from(client_host):
    return Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/api/v1/run-gauntlet",
            "raw_path": b"/api/v1/run-gauntlet",
            "query_string": b"",
            "headers": [],
            "client": (client_host, 12345),
            "server": ("127.0.0.1", 8000),
        }
    )


class GauntletTests(unittest.TestCase):
    def test_digest_gate_detects_a_changed_byte(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            artifact = Path(temporary_directory) / "fixture.bin"
            original = b"known test fixture"
            artifact.write_bytes(original)
            expected_digest = hashlib.sha256(original).hexdigest()

            self.assertEqual(_digest_status(artifact, expected_digest), "PASS")
            artifact.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
            self.assertEqual(_digest_status(artifact, expected_digest), "FAIL")

    def test_percentile_handles_empty_and_ordered_samples(self):
        self.assertIsNone(_percentile([], 0.95))
        self.assertEqual(_percentile([4.0, 1.0, 3.0, 2.0], 0.5), 2.0)

    def test_gauntlet_configuration_caps_benchmark_scale(self):
        config = GauntletConfig()
        self.assertEqual(config.requests_per_endpoint, DEFAULT_BENCHMARK_REQUESTS)
        self.assertEqual(config.session_request_count, DEFAULT_SESSION_REQUESTS)
        self.assertEqual(config.concurrency, MAX_CONCURRENCY)
        self.assertEqual(config.http_limits.max_connections, 16)
        self.assertEqual(config.http_limits.max_keepalive_connections, 16)
        self.assertEqual(
            _benchmark_stage_name(config),
            "Benign 2,000-request loopback keep-alive benchmark",
        )
        self.assertEqual(
            _benchmark_stage_name(
                GauntletConfig(requests_per_endpoint=500)
            ),
            "Benign 500-request loopback keep-alive benchmark",
        )
        with self.assertRaises(ValueError):
            GauntletConfig(requests_per_endpoint=100_001)
        with self.assertRaises(ValueError):
            GauntletConfig(concurrency=17)

    def test_benchmark_failure_breakdown_classifies_errors(self):
        class FakeResponse:
            status_code = 503

        class FakeClient:
            def __init__(self):
                self.results = iter(
                    (
                        httpx.TimeoutException("timed out"),
                        httpx.ConnectError("connection refused"),
                        FakeResponse(),
                        type("OkResponse", (), {"status_code": 200})(),
                    )
                )

            async def get(self, _url, *, headers):
                result = next(self.results)
                if isinstance(result, Exception):
                    raise result
                return result

        result = asyncio.run(
            _benchmark_endpoint(
                FakeClient(),
                "http://127.0.0.1/health",
                GauntletConfig(requests_per_endpoint=4, concurrency=1),
            )
        )
        self.assertEqual(result["failures"], 3)
        self.assertEqual(
            result["failure_reasons"],
            {
                "timeout_errors": 1,
                "connect_errors": 1,
                "http_5xx_errors": 1,
                "http_status_errors": 0,
                "other_request_errors": 0,
            },
        )

    def test_version_lookup_runs_explicit_executable_paths(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            executable = Path(temporary_directory) / "rustc"
            executable.write_text(
                "#!/bin/sh\nprintf 'rustc 1.90.0 (test)\\n'\n",
                encoding="utf-8",
            )
            executable.chmod(0o755)
            self.assertEqual(
                _version_from_candidates([executable]),
                "rustc 1.90.0 (test)",
            )

    def test_scorecard_pdf_preserves_skipped_status_visibility(self):
        stages = [
            {
                "stage": 1,
                "test_name": "Artifact check",
                "key_metric": "5/5 matched",
                "threshold": "5/5",
                "status": "PASS",
            },
            {
                "stage": 3,
                "test_name": "Stateful flow",
                "key_metric": "Not run",
                "threshold": "Skipped",
                "status": "SKIPPED",
            },
        ]
        pdf = _render_scorecard_pdf("gauntlet-test-id", stages)
        text = "\n".join(
            page.extract_text() or ""
            for page in PdfReader(BytesIO(pdf)).pages
        )
        valid, issues = verify_visible_content(
            text,
            {
                "report_id": "gauntlet-test-id",
                "visible_content": {
                    "control_statuses": {
                        "REV-GA-01": "PASS",
                        "REV-GA-03": "SKIPPED",
                    },
                    "sha256_hashes": [],
                },
            },
        )
        self.assertTrue(valid, issues)


class GauntletApiTests(unittest.IsolatedAsyncioTestCase):
    async def test_health_response_is_cached_for_one_second_without_schema_changes(self):
        original_cache = dashboard_app._health_response_cache
        dashboard_app._health_response_cache = None
        dashboard_app.app.state.integrity_status = {"status": "VERIFIED"}
        dashboard_app.app.state.performance_benchmark_status = "running"
        try:
            with patch.object(
                dashboard_app.time,
                "monotonic",
                side_effect=(10.0, 10.5, 11.01),
            ):
                first = await dashboard_app.health()
                dashboard_app.app.state.performance_benchmark_status = "complete"
                cached = await dashboard_app.health()
                refreshed = await dashboard_app.health()
            expected_keys = {
                "status",
                "integrity_status",
                "performance_benchmark_status",
            }
            self.assertEqual(set(first), expected_keys)
            self.assertEqual(cached, first)
            self.assertEqual(refreshed["performance_benchmark_status"], "complete")
        finally:
            dashboard_app._health_response_cache = original_cache

    async def test_post_endpoint_runs_only_for_loopback_clients(self):
        with patch.object(
            dashboard_app, "execute_gauntlet", return_value={"verdict": "test"}
        ) as execute:
            result = await dashboard_app.run_gauntlet_endpoint(
                _request_from("127.0.0.1")
            )
        self.assertEqual(result, {"verdict": "test"})
        execute.assert_called_once_with(2_000, 16, 500)

        with self.assertRaises(HTTPException) as raised:
            await dashboard_app.run_gauntlet_endpoint(_request_from("192.0.2.10"))
        self.assertEqual(raised.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
