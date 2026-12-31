from __future__ import annotations

import asyncio
import hashlib
import json
import tempfile
import unittest
from html import unescape
from io import BytesIO
from pathlib import Path
from uuid import uuid4
from unittest.mock import AsyncMock, Mock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx
from pypdf import PdfReader, PdfWriter
from fastapi.testclient import TestClient

import app as dashboard_app
from unified_report import (
    REQUIRED_STACK_COMPONENTS,
    REPORT_ATTRIBUTION,
    collect_stack_integrity,
    generate_unified_report,
    render_html_report,
    render_markdown_report,
    render_technical_html,
    run_concurrency_benchmark,
    verify_stack_integrity_at_report_time,
)
from report_signing import PDF_METADATA_KEYS


class UnifiedReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest_directory = tempfile.TemporaryDirectory()
        cls.manifest_path = Path(cls.manifest_directory.name) / "integrity_manifest.json"
        cls.manifest_path_patch = patch.object(
            dashboard_app, "INTEGRITY_MANIFEST_PATH", cls.manifest_path
        )
        cls.manifest_path_patch.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.manifest_path_patch.stop()
        cls.manifest_directory.cleanup()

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
            "baseline_benchmark": {
                "total_requests": 500,
                "concurrency": 25,
                "warmup_requests": 20,
                "elapsed_seconds": 29.37,
                "latency_samples_ms": list(range(1, 21)),
                "percentiles_ms": {"p50": 10.0, "p90": 18.0, "p95": 19.0, "p99": 20.0},
                "successful_requests": 500,
                "success_rate_percent": 100.0,
                "error_count": 0,
                "throughput_rps": 17.03,
            },
            "protected_benchmark": {
                "total_requests": 500,
                "concurrency": 25,
                "warmup_requests": 20,
                "elapsed_seconds": 29.76,
                "latency_samples_ms": list(range(2, 22)),
                "percentiles_ms": {"p50": 11.0, "p90": 19.0, "p95": 20.0, "p99": 21.0},
                "successful_requests": 500,
                "success_rate_percent": 100.0,
                "error_count": 0,
                "throughput_rps": 16.80,
            },
            "stack_integrity": [
                {
                    "component": component,
                    "file_path": f"/runtime/{index}",
                    "expected_sha256": "a" * 64,
                    "computed_sha256": "a" * 64,
                    "status": "VERIFIED",
                    "detail": "Computed digest matches the manifest",
                    "required": True,
                }
                for index, component in enumerate(REQUIRED_STACK_COMPONENTS)
            ],
        }
        self.snapshot["startup_integrity"] = {
            "status": "VERIFIED",
            "artifacts": [
                dict(record) for record in self.snapshot["stack_integrity"]
            ],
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
            "hash": "a" * 64,
            "expectedHash": "a" * 64,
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
            "Product Stage | v0.1.0 (Working Prototype) — Local Loopback Environment",
            "Target Host / Environment | localhost loopback; v0.1.0 working prototype environment",
            "Assessment Boundary | Local Revivor v0.1.0 working prototype components and loopback probes only",
            "Assessment scope:** Local loopback v0.1.0 working prototype; no third-party system tested",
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
            "50.00 req/s",
            "45.00 req/s",
            "recovery 12.50 ms",
            "session survival 98.00%",
            "Loopback binding verified; unencrypted HTTP active (mTLS planned for v0.2).",
            "500 requests / 25 workers",
            "29.37 s",
            "p50: 1.00 ms / p95: 1.00 ms",
            "HTTP request success rate | 100.00% (500/500) | 100.00% (500/500)",
            "Benchmark reflects 500 concurrent HTTP requests across 25 parallel workers per endpoint after a 20-request warm-up window.",
        ):
            self.assertIn(expected, markdown)

        for expected in (
            "v0.1.0 (Working Prototype) — Local Loopback Environment",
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
        self.assertIn("a" * 64, markdown)
        self.assertIn("A file's digital fingerprint", visible_html)
        self.assertIn(REPORT_ATTRIBUTION, markdown)
        self.assertIn("Audit Submission Guide", markdown)
        self.assertIn(
            "Technical assessors, security engineers, and external auditors",
            markdown,
        )
        self.assertNotIn("use this Plain-English Report", markdown)
        self.assertIn(REPORT_ATTRIBUTION, visible_html)
        for expected in (
            "Document Control",
            "v0.1.0 (Working Prototype) — Local Loopback Environment",
            "localhost loopback; v0.1.0 working prototype environment",
            "Local Revivor v0.1.0 working prototype components and loopback probes only",
            "Local loopback v0.1.0 working prototype; no third-party system tested",
            "Executive Assessment and Scope",
            "Control Effectiveness Matrix",
            "Empirical Performance and Resilience Telemetry",
            "Four-Wave Adversarial Drill Scorecard",
            "Chaos Sinkhole IOC Log",
            "Table 2A: Host Runtime Stack Integrity",
            "Table 2B: External / Client Artifact Integrity",
            "Envoy binary",
            "Proxy-Wasm filter module",
            "eBPF LSM object",
            "Rust + moka Healing Daemon binary",
            "Local ONNX Drift Engine model",
            "firmware.bin",
            "payload-sha256",
            "@media print",
            "window.print()",
            REPORT_ATTRIBUTION,
        ):
            self.assertIn(expected, visible_technical_html)
        self.assertNotIn("computer-generated", visible_html.lower())
        self.assertNotIn("computer-generated", visible_technical_html.lower())

    def test_sinkhole_summary_and_raw_iocs_are_separated(self) -> None:
        empty_payload_hash = (
            "e3b0c44298fc1c149afbf4c8996fb924"
            "27ae41e4649b934ca495991b7852b855"
        )
        captures = [
            {
                "timestamp": f"2026-01-01T00:00:{index:02d}+00:00",
                "method": "POST",
                "source_path": f"/capture/{index}",
                "user_agent": (
                    "Revivor-Local-Chaos-Drill/1.0"
                    if index < 40
                    else "python-httpx/0.29.0"
                ),
                "canary_token": f"canary-{index}",
                "body_sha256": (
                    empty_payload_hash if index == 0 else "nonempty-payload-hash"
                ),
            }
            for index in range(42)
        ]
        snapshot = {
            **self.snapshot,
            "captures": {"total": 42, "captures": captures},
        }
        markdown = render_markdown_report(
            snapshot, self.audit, self.drill, self.firmware
        )
        section_six = markdown.split("## 6. Chaos Sinkhole IOC Log", 1)[1].split(
            "## 7.", 1
        )[0]

        self.assertIn("42 cumulative since sinkhole start", section_six)
        self.assertIn("42 currently retained", section_six)
        self.assertIn("2026-01-01T00:00:00+00:00", section_six)
        self.assertIn("2026-01-01T00:00:41+00:00", section_six)
        self.assertIn("Revivor-Local-Chaos-Drill/1.0: 40", section_six)
        self.assertIn("python-httpx/0.29.0: 2", section_six)
        self.assertIn("2 unique SHA-256 hash(es)", section_six)
        self.assertIn(f"observed 1 time(s): `{empty_payload_hash}`", section_six)
        self.assertNotIn("| Timestamp | Method & Path", section_six)
        self.assertLess(
            markdown.index("## 8. Audit Submission Guide"),
            markdown.index("## Appendix A: Chaos Sinkhole Raw IOC Logs"),
        )
        appendix = markdown.split("## Appendix A: Chaos Sinkhole Raw IOC Logs", 1)[1]
        self.assertIn("| Timestamp | Method & Path", appendix)
        self.assertIn("canary-41", appendix)

        technical_html = render_technical_html(
            snapshot, self.audit, self.drill, self.firmware
        )
        self.assertIn("42 cumulative since sinkhole start", technical_html)
        self.assertIn("canary-41", technical_html)
        self.assertLess(
            technical_html.index("<h2>8. Audit Submission Guide</h2>"),
            technical_html.index("<h2>Appendix A: Chaos Sinkhole Raw IOC Logs</h2>"),
        )

    def test_control_matrix_warns_when_transport_or_kernel_event_is_unverified(self) -> None:
        report = render_markdown_report(
            self.snapshot, self.audit, self.drill, self.firmware
        )
        control_rows = {
            line.split("|")[1].strip(): line
            for line in report.splitlines()
            if line.startswith("| REV-")
        }
        self.assertIn("| WARN |", control_rows["REV-TR-01"])
        self.assertIn(
            "Loopback binding verified; unencrypted HTTP active (mTLS planned for v0.2).",
            control_rows["REV-TR-01"],
        )
        self.assertIn("| PASS |", control_rows["REV-KM-03"])

        self.drill["metrics"]["kernel_probe"]["event_observed"] = False
        report = render_markdown_report(
            self.snapshot, self.audit, self.drill, self.firmware
        )
        kernel_row = next(
            line for line in report.splitlines() if line.startswith("| REV-KM-03 |")
        )
        self.assertIn("| WARN |", kernel_row)
        self.assertIn(
            "Sensor health verified, but no kernel enforcement event was triggered",
            kernel_row,
        )

        secure_snapshot = {
            **self.snapshot,
            "stack": {
                **self.snapshot["stack"],
                "transport_security": {
                    "tls_verified": True,
                    "mtls_verified": True,
                },
            },
        }
        secure_report = render_markdown_report(
            secure_snapshot, self.audit, self.drill, self.firmware
        )
        transport_row = next(
            line for line in secure_report.splitlines() if line.startswith("| REV-TR-01 |")
        )
        self.assertIn("| PASS |", transport_row)
        self.assertIn(
            "HTTPS with actively verified TLS/mTLS", secure_report
        )

    def test_stack_integrity_control_requires_all_required_hashes_and_optional_client_match(self) -> None:
        report = render_markdown_report(
            self.snapshot, self.audit, self.drill, None
        )
        self.assertIn("| REV-SI-05 |", report)
        integrity_row = next(
            line for line in report.splitlines() if line.startswith("| REV-SI-05 |")
        )
        self.assertIn("| PASS |", integrity_row)
        self.assertIn(
            "No external client artifact submitted during this run", report
        )

        self.snapshot["stack_integrity"][0]["status"] = "MISSING"
        report = render_markdown_report(
            self.snapshot, self.audit, self.drill, None
        )
        integrity_row = next(
            line for line in report.splitlines() if line.startswith("| REV-SI-05 |")
        )
        self.assertIn("| FAIL |", integrity_row)

        self.snapshot["stack_integrity"][0]["status"] = "VERIFIED"
        self.firmware["hash"] = "b" * 64
        report = render_markdown_report(
            self.snapshot, self.audit, self.drill, self.firmware
        )
        integrity_row = next(
            line for line in report.splitlines() if line.startswith("| REV-SI-05 |")
        )
        self.assertIn("| FAIL |", integrity_row)

        self.firmware["hash"] = "a" * 64
        self.firmware["expectedHash"] = None
        report = render_markdown_report(
            self.snapshot, self.audit, self.drill, self.firmware
        )
        integrity_row = next(
            line for line in report.splitlines() if line.startswith("| REV-SI-05 |")
        )
        self.assertIn("| WARN |", integrity_row)

        self.snapshot["startup_integrity"]["artifacts"][0]["status"] = "MISMATCH"
        report = render_markdown_report(
            self.snapshot, self.audit, self.drill, None
        )
        integrity_row = next(
            line for line in report.splitlines() if line.startswith("| REV-SI-05 |")
        )
        self.assertIn("| FAIL |", integrity_row)
        self.assertIn("Startup Status", report)
        self.assertIn("Report-Time Status", report)

    def test_report_detects_integrity_manifest_changes_after_startup(self) -> None:
        self.snapshot["startup_integrity"]["artifacts"][0][
            "expected_sha256"
        ] = "b" * 64
        report = render_markdown_report(
            self.snapshot, self.audit, self.drill, None
        )
        integrity_row = next(
            line for line in report.splitlines() if line.startswith("| REV-SI-05 |")
        )
        self.assertIn("| FAIL |", integrity_row)
        self.assertIn(
            "Manifest path or expected SHA-256 changed after application startup",
            report,
        )

    def test_server_stack_hashing_uses_manifest_expected_digests(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            artifacts = []
            expected_status = {
                REQUIRED_STACK_COMPONENTS[0]: "VERIFIED",
                REQUIRED_STACK_COMPONENTS[1]: "MISMATCH",
                REQUIRED_STACK_COMPONENTS[2]: "MISSING",
                REQUIRED_STACK_COMPONENTS[3]: "MISSING",
                REQUIRED_STACK_COMPONENTS[4]: "VERIFIED",
            }
            for index, component in enumerate(REQUIRED_STACK_COMPONENTS):
                relative_path = f"artifacts/component-{index}.bin"
                artifact_path = root / relative_path
                artifact_path.parent.mkdir(parents=True, exist_ok=True)
                expected_hash = None
                if index != 2:
                    content = f"artifact-{index}".encode()
                    artifact_path.write_bytes(content)
                    computed = hashlib.sha256(content).hexdigest()
                    expected_hash = (
                        computed
                        if index in {0, 4}
                        else "0" * 64 if index == 1 else None
                    )
                artifacts.append(
                    {
                        "component": component,
                        "path": relative_path,
                        "expected_sha256": expected_hash,
                        "required": True,
                    }
                )
            manifest = root / "integrity_manifest.json"
            manifest.write_text(json.dumps({"artifacts": artifacts}), encoding="utf-8")

            results = collect_stack_integrity(manifest, root)

        self.assertEqual(
            {record["component"]: record["status"] for record in results},
            expected_status,
        )
        self.assertEqual(
            results[0]["computed_sha256"],
            hashlib.sha256(b"artifact-0").hexdigest(),
        )

    def test_server_stack_hashing_accepts_generated_manifest_schema(self) -> None:
        manifest_components = {
            "envoy_proxy": REQUIRED_STACK_COMPONENTS[0],
            "proxy_wasm_filter": REQUIRED_STACK_COMPONENTS[1],
            "ebpf_lsm_program": REQUIRED_STACK_COMPONENTS[2],
            "healing_daemon": REQUIRED_STACK_COMPONENTS[3],
            "onnx_drift_model": REQUIRED_STACK_COMPONENTS[4],
        }
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            artifacts = {}
            for index, (key, _) in enumerate(manifest_components.items()):
                relative_path = f"artifacts/component-{index}.bin"
                artifact_path = root / relative_path
                artifact_path.parent.mkdir(parents=True, exist_ok=True)
                content = f"generated-artifact-{index}".encode()
                artifact_path.write_bytes(content)
                artifacts[key] = {
                    "path": str(artifact_path.resolve()),
                    "expected_sha256": hashlib.sha256(content).hexdigest(),
                    "required": True,
                }
            manifest = root / "integrity_manifest.json"
            manifest.write_text(
                json.dumps({"schema_version": "1.0", "artifacts": artifacts}),
                encoding="utf-8",
            )

            results = collect_stack_integrity(manifest, root)

        self.assertEqual(len(results), len(REQUIRED_STACK_COMPONENTS))
        self.assertTrue(all(record["status"] == "VERIFIED" for record in results))

    def test_report_time_hashing_uses_cached_startup_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            artifacts = []
            for index, component in enumerate(REQUIRED_STACK_COMPONENTS):
                artifact_path = root / f"artifact-{index}.bin"
                content = f"startup-baseline-{index}".encode()
                artifact_path.write_bytes(content)
                artifacts.append(
                    {
                        "component": component,
                        "path": str(artifact_path),
                        "expected_sha256": hashlib.sha256(content).hexdigest(),
                        "required": True,
                    }
                )
            manifest = root / "integrity_manifest.json"
            manifest.write_text(json.dumps({"artifacts": artifacts}), encoding="utf-8")
            startup_records = collect_stack_integrity(manifest, root)
            startup_state = {
                "manifest_path": str(manifest),
                "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                "artifacts": startup_records,
            }

            initial_report_records = verify_stack_integrity_at_report_time(
                startup_state
            )
            self.assertTrue(
                all(record["status"] == "VERIFIED" for record in initial_report_records)
            )

            (root / "artifact-0.bin").write_bytes(b"modified after startup")
            drifted_records = verify_stack_integrity_at_report_time(startup_state)

            self.assertEqual(drifted_records[0]["status"], "MISMATCH")
            self.assertEqual(drifted_records[1]["status"], "VERIFIED")

            manifest.write_text('{"tampered": true}', encoding="utf-8")
            tampered_manifest_records = verify_stack_integrity_at_report_time(
                startup_state
            )
            self.assertTrue(
                all(record["status"] == "MISMATCH" for record in tampered_manifest_records)
            )

    def test_availability_control_requires_perfect_drill_and_benchmark_threshold(self) -> None:
        self.drill["metrics"]["legitimate_session_survival_rate"] = 100.0
        report = render_markdown_report(
            self.snapshot, self.audit, self.drill, self.firmware
        )
        availability_row = next(
            line for line in report.splitlines() if line.startswith("| REV-AV-04 |")
        )
        self.assertIn("| PASS |", availability_row)

        self.snapshot["protected_benchmark"]["success_rate_percent"] = 99.49
        report = render_markdown_report(
            self.snapshot, self.audit, self.drill, self.firmware
        )
        availability_row = next(
            line for line in report.splitlines() if line.startswith("| REV-AV-04 |")
        )
        self.assertIn("| WARN |", availability_row)

    def test_async_concurrency_benchmark_respects_worker_limit_and_counts_errors(self) -> None:
        requests_seen = 0
        active_requests = 0
        max_active_requests = 0
        lock = asyncio.Lock()

        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal requests_seen, active_requests, max_active_requests
            async with lock:
                requests_seen += 1
                request_number = requests_seen
                active_requests += 1
                max_active_requests = max(max_active_requests, active_requests)
            await asyncio.sleep(0.005)
            async with lock:
                active_requests -= 1
            if request_number == 25:
                raise httpx.ReadTimeout("simulated benchmark timeout")
            status = 503 if request_number > 20 and request_number % 10 == 0 else 200
            return httpx.Response(status, request=request)

        result = asyncio.run(
            run_concurrency_benchmark(
                "http://benchmark.test/",
                total_requests=20,
                concurrency=4,
                transport=httpx.MockTransport(handler),
            )
        )

        self.assertEqual(requests_seen, 40)
        self.assertGreater(max_active_requests, 1)
        self.assertLessEqual(max_active_requests, 4)
        self.assertEqual(result["total_requests"], 20)
        self.assertEqual(result["concurrency"], 4)
        self.assertEqual(result["warmup_requests"], 20)
        self.assertEqual(result["successful_requests"], 17)
        self.assertEqual(result["error_count"], 3)
        self.assertEqual(result["success_rate_percent"], 85.0)
        self.assertEqual(len(result["latency_samples_ms"]), 19)
        self.assertGreater(result["throughput_rps"], 0)

    def test_report_benchmarks_baseline_then_protected_sequentially(self) -> None:
        benchmark_result = {
            "total_requests": 500,
            "concurrency": 25,
            "warmup_requests": 20,
            "elapsed_seconds": 30.0,
            "latency_samples_ms": [1.0, 2.0, 3.0],
            "percentiles_ms": {"p50": 2.0, "p90": 3.0, "p95": 3.0, "p99": 3.0},
            "successful_requests": 500,
            "success_rate_percent": 100.0,
            "error_count": 0,
            "throughput_rps": 16.666666,
        }
        engine = Mock()
        engine._query_stack = AsyncMock(return_value={"health": {}, "events": []})
        engine._query_sinkhole_captures = AsyncMock(return_value=None)
        engine._stack_summary = Mock(return_value={})
        benchmark = AsyncMock(side_effect=[benchmark_result, benchmark_result])

        with (
            patch("unified_report.run_concurrency_benchmark", benchmark),
            patch("unified_report.collect_stack_integrity", return_value=[]),
        ):
            report = asyncio.run(
                generate_unified_report(engine, None, None, None)
            )

        self.assertEqual(
            [call.args[0] for call in benchmark.await_args_list],
            ["http://127.0.0.1:8000/", "http://127.0.0.1:10000/"],
        )
        self.assertEqual(len(report), 6)
        self.assertIn("500 requests / 25 workers", report["markdown"])
        self.assertEqual(report["evidence_payload"]["report_id"], report["report_id"])
        self.assertTrue(report["evidence_payload"]["visible_content"]["control_statuses"])

    def test_export_report_can_skip_expensive_benchmark_requests(self) -> None:
        engine = Mock()
        engine._query_stack = AsyncMock(return_value={"health": {}, "events": []})
        engine._query_sinkhole_captures = AsyncMock(return_value=None)
        engine._stack_summary = Mock(return_value={})

        with (
            patch("unified_report.run_concurrency_benchmark", new_callable=AsyncMock) as benchmark,
            patch("unified_report.collect_stack_integrity", return_value=[]),
        ):
            report = asyncio.run(
                generate_unified_report(
                    engine,
                    None,
                    None,
                    None,
                    include_benchmarks=False,
                )
            )

        benchmark.assert_not_awaited()
        self.assertIn(
            "Concurrency benchmark was not available when this report was generated",
            report["markdown"],
        )
        self.assertIn("Unavailable", report["markdown"])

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
        generator.assert_awaited_once()
        generator_args = generator.await_args.args
        self.assertEqual(generator_args[:4], (dashboard_app.engine, audit, drill, firmware))
        self.assertEqual(generator_args[4], dashboard_app.app.state.integrity_status)
        self.assertEqual(generator_args[5], self.manifest_path)
        self.assertEqual(generator.await_args.kwargs["benchmark_results"], None)
        self.assertFalse(generator.await_args.kwargs["include_benchmarks"])

    def test_startup_creates_baseline_only_when_missing_and_logs_warning(self) -> None:
        records = [dict(record) for record in self.snapshot["stack_integrity"]]

        def create_manifest(_project_root, manifest_path):
            manifest_path.write_text('{"artifacts": {}}', encoding="utf-8")

        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(
                dashboard_app,
                "INTEGRITY_MANIFEST_PATH",
                Path(directory) / "integrity_manifest.json",
            ),
            patch.object(dashboard_app, "build_manifest", side_effect=create_manifest) as build,
            patch.object(
                dashboard_app,
                "collect_stack_integrity",
                return_value=records,
            ),
            self.assertLogs("revivor.integrity", level="WARNING") as captured,
        ):
            status = asyncio.run(dashboard_app._startup_integrity_status())

        build.assert_called_once()
        self.assertEqual(status["status"], "VERIFIED")
        self.assertIn(
            "No baseline integrity_manifest.json found; initialized new baseline manifest.",
            captured.output[0],
        )

    def test_existing_startup_manifest_is_not_rewritten_on_integrity_drift(self) -> None:
        records = [dict(record) for record in self.snapshot["stack_integrity"]]
        records[0]["status"] = "MISMATCH"
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(
                dashboard_app,
                "INTEGRITY_MANIFEST_PATH",
                Path(directory) / "integrity_manifest.json",
            ) as manifest_path,
        ):
            manifest_path.write_text('{"baseline": "unchanged"}', encoding="utf-8")
            original = manifest_path.read_text(encoding="utf-8")
            with (
                patch.object(dashboard_app, "build_manifest") as build,
                patch.object(
                    dashboard_app,
                    "collect_stack_integrity",
                    return_value=records,
                ),
                self.assertLogs("revivor.integrity", level="CRITICAL") as captured,
            ):
                status = asyncio.run(dashboard_app._startup_integrity_status())

            build.assert_not_called()
            self.assertEqual(manifest_path.read_text(encoding="utf-8"), original)
            self.assertEqual(status["status"], "CRITICAL")
            self.assertEqual(status["findings"][0]["status"], "MISMATCH")
            self.assertIn("MISMATCH or MISSING", captured.output[0])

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

    def test_signed_pdf_endpoint_writes_metadata_and_companion_and_verify_api_accepts_bundle(self) -> None:
        report_id = str(uuid4())
        payload = {
            "schema_version": "1.0",
            "report_id": report_id,
            "generated_utc": "2026-12-28T21:00:00+00:00",
            "visible_content": {
                "report_id": report_id,
                "control_statuses": {},
                "sha256_hashes": [],
            },
        }
        report = {
            "report_id": report_id,
            "generated_utc": payload["generated_utc"],
            "evidence_payload": payload,
            "technical_html": "<html><body>report</body></html>",
        }
        private_key = Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            private_path = root / "private.pem"
            public_path = root / "public.pem"
            private_path.write_bytes(
                private_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            public_path.write_bytes(
                private_key.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
            pdf_writer = PdfWriter()
            pdf_writer.add_blank_page(width=612, height=792)
            raw_buffer = BytesIO()
            pdf_writer.write(raw_buffer)

            generator = AsyncMock(return_value=report)
            renderer = AsyncMock(return_value=raw_buffer.getvalue())
            with (
                patch.object(dashboard_app, "SIGNING_PRIVATE_KEY_PATH", str(private_path)),
                patch.object(dashboard_app, "SIGNING_PUBLIC_KEY_PATH", public_path),
                patch.object(dashboard_app, "REPORT_OUTPUT_DIR", root / "reports"),
                patch.object(dashboard_app, "unified_report", generator),
                patch.object(dashboard_app, "render_html_to_pdf", renderer),
                TestClient(dashboard_app.app) as client,
            ):
                pdf_response = client.post(
                    "/api/v1/reports/technical.pdf",
                    json={},
                )
                self.assertEqual(pdf_response.status_code, 200, pdf_response.text)
                self.assertEqual(
                    PdfReader(BytesIO(pdf_response.content)).metadata[
                        PDF_METADATA_KEYS["report_id"]
                    ],
                    report_id,
                )
                evidence_response = client.get(
                    f"/api/v1/reports/{report_id}/evidence.json"
                )
                self.assertEqual(evidence_response.status_code, 200)
                self.assertEqual(
                    evidence_response.json()["canonical_payload"],
                    PdfReader(BytesIO(pdf_response.content))
                    .metadata[PDF_METADATA_KEYS["canonical_payload"]],
                )
                verification = client.post(
                    "/api/v1/verify-report",
                    files={
                        "file": (
                            f"report_{report_id}.evidence.json",
                            evidence_response.content,
                            "application/json",
                        )
                    },
                )

        self.assertEqual(verification.status_code, 200, verification.text)
        self.assertTrue(verification.json()["valid"])
        self.assertEqual(verification.json()["pdf_metadata_signature"], "VALID")

    def test_dashboard_has_prominent_full_stack_export_button(self) -> None:
        with TestClient(dashboard_app.app) as client:
            response = client.get("/dashboard")
            health_response = client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertIn("Afternoon Security and Drift Audit", response.text)
        self.assertIn("Revivor v0.1.0 (Working Prototype)", response.text)
        self.assertNotIn("Early Prototype", response.text)
        self.assertIn("Complete Full-Stack Audit Report", response.text)
        self.assertIn("Download Technical Report (.md)", response.text)
        self.assertIn("Download / Print Technical PDF", response.text)
        self.assertIn("Download / Print Plain-English PDF", response.text)
        self.assertIn("Print Live Dashboard", response.text)
        self.assertIn("How to Use These Reports for Compliance", response.text)
        self.assertEqual(health_response.status_code, 200)
        self.assertIn("integrity_status", health_response.json())
