#!/usr/bin/env python3

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from uuid import uuid4

import httpx
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

from report_signing import (
    canonical_json,
    sign_pdf_bytes,
    verify_report_bytes,
)
from unified_report import collect_stack_integrity


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCORECARD_DIR = PROJECT_ROOT / "benchmarks"
SCORECARD_PATH = SCORECARD_DIR / "gauntlet_scorecard.json"
PDF_PATH = SCORECARD_DIR / "gauntlet_report.pdf"
EVIDENCE_PATH = SCORECARD_DIR / "gauntlet_report.evidence.json"
MANIFEST_PATH = Path(
    os.environ.get(
        "REVIVOR_INTEGRITY_MANIFEST",
        str(PROJECT_ROOT / "integrity_manifest.json"),
    )
)
if not MANIFEST_PATH.is_absolute():
    MANIFEST_PATH = PROJECT_ROOT / MANIFEST_PATH

BASELINE_URL = "http://127.0.0.1:8000/health"
PROTECTED_URL = "http://127.0.0.1:10000/health"
ENVOY_BASE_URL = "http://127.0.0.1:10000/"
AGENT_URL = "http://127.0.0.1:8181"
QUARANTINE_URL = "http://127.0.0.1:3001"
MAX_REQUESTS = 100_000
DEFAULT_BENCHMARK_REQUESTS = 2_000
DEFAULT_SESSION_REQUESTS = 500
MAX_CONCURRENCY = 16
MAX_SESSION_MEMORY_GROWTH_BYTES = 512 * 1024 * 1024
logger = logging.getLogger("revivor.gauntlet")
_run_lock = threading.Lock()

try:
    import resource
except ImportError:  # pragma: no cover - resource is not available on Windows
    resource = None


@dataclass(frozen=True)
class GauntletConfig:
    requests_per_endpoint: int = DEFAULT_BENCHMARK_REQUESTS
    concurrency: int = MAX_CONCURRENCY
    session_request_count: int = DEFAULT_SESSION_REQUESTS

    def __post_init__(self) -> None:
        if not 1 <= self.requests_per_endpoint <= MAX_REQUESTS:
            raise ValueError(
                f"--requests must be between 1 and {MAX_REQUESTS}"
            )
        if not 1 <= self.concurrency <= MAX_CONCURRENCY:
            raise ValueError(f"--concurrency must be between 1 and {MAX_CONCURRENCY}")
        if not 1 <= self.session_request_count <= MAX_REQUESTS:
            raise ValueError(
                f"--session-requests must be between 1 and {MAX_REQUESTS}"
            )

    @property
    def http_limits(self) -> httpx.Limits:
        return httpx.Limits(
            max_connections=self.concurrency,
            max_keepalive_connections=self.concurrency,
        )


class GauntletAlreadyRunning(RuntimeError):
    pass


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _digest_status(path: Path, expected_digest: str) -> str:
    if not path.is_file():
        return "FAIL"
    return "PASS" if _sha256_file(path) == expected_digest else "FAIL"


def _verify_integrity() -> dict:
    records = collect_stack_integrity(MANIFEST_PATH, PROJECT_ROOT)
    required = {
        "envoy_proxy",
        "healing_daemon",
        "proxy_wasm_filter",
        "ebpf_lsm_program",
        "onnx_drift_model",
    }
    checked = {str(record["component"]): record for record in records}
    aliases = {
        "envoy_proxy": "Envoy binary",
        "healing_daemon": "Rust + moka Healing Daemon binary",
        "proxy_wasm_filter": "Proxy-Wasm filter module",
        "ebpf_lsm_program": "eBPF LSM object",
        "onnx_drift_model": "Local ONNX Drift Engine model",
    }
    component_records = {}
    for key, label in aliases.items():
        record = checked.get(label)
        if record is None:
            component_records[key] = {
                "status": "FAIL",
                "detail": "Missing manifest component",
            }
        else:
            component_records[key] = {
                "status": "PASS" if record["status"] == "VERIFIED" else "FAIL",
                "detail": record["detail"],
                "sha256": record["computed_sha256"],
            }

    with tempfile.TemporaryDirectory(prefix="revivor-gauntlet-integrity-") as temp_dir:
        dummy = Path(temp_dir) / "tamper-check.bin"
        original = b"revivor integrity gate"
        dummy.write_bytes(original)
        expected_digest = hashlib.sha256(original).hexdigest()
        dummy.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        tamper_detected = _digest_status(dummy, expected_digest) == "FAIL"

    all_artifacts_match = all(
        component_records[name]["status"] == "PASS"
        for name in required
    )
    passed = all_artifacts_match and tamper_detected
    return {
        "status": "PASS" if passed else "FAIL",
        "key_metric": (
            f"{sum(item['status'] == 'PASS' for item in component_records.values())}/"
            f"{len(required)} artifact hashes match; tamper gate "
            f"{'detected mismatch' if tamper_detected else 'failed'}"
        ),
        "threshold": "5/5 live artifacts verified; modified byte rejected",
        "artifacts": component_records,
        "negative_tamper_gate": "PASS" if tamper_detected else "FAIL",
    }


def _percentile(samples: list[float], percentile: float) -> float | None:
    if not samples:
        return None
    ordered = sorted(samples)
    rank = max(1, int((len(ordered) - 1) * percentile + 0.999999))
    index = min(len(ordered) - 1, max(0, rank - 1))
    return ordered[index]


async def _benchmark_endpoint(
    client: httpx.AsyncClient,
    url: str,
    config: GauntletConfig,
) -> dict:
    durations: list[float] = []
    successes = 0
    failures = 0
    failure_reasons = {
        "timeout_errors": 0,
        "connect_errors": 0,
        "http_5xx_errors": 0,
        "http_status_errors": 0,
        "other_request_errors": 0,
    }
    started = time.perf_counter()
    indices = iter(range(config.requests_per_endpoint))

    async def request_once() -> None:
        nonlocal successes, failures
        while True:
            index = next(indices, None)
            if index is None:
                return
            request_started = time.perf_counter()
            try:
                response = await client.get(
                    url,
                    headers={"X-Gauntlet-Request": str(index)},
                )
                durations.append((time.perf_counter() - request_started) * 1000)
                if response.status_code == 200:
                    successes += 1
                else:
                    failures += 1
                    if response.status_code >= 500:
                        failure_reasons["http_5xx_errors"] += 1
                    else:
                        failure_reasons["http_status_errors"] += 1
            except httpx.TimeoutException:
                failures += 1
                failure_reasons["timeout_errors"] += 1
                durations.append((time.perf_counter() - request_started) * 1000)
            except httpx.ConnectError:
                failures += 1
                failure_reasons["connect_errors"] += 1
                durations.append((time.perf_counter() - request_started) * 1000)
            except httpx.HTTPError:
                failures += 1
                failure_reasons["other_request_errors"] += 1
                durations.append((time.perf_counter() - request_started) * 1000)

    await asyncio.gather(
        *(
            request_once()
            for _ in range(
                min(config.concurrency, config.requests_per_endpoint)
            )
        )
    )
    elapsed = max(time.perf_counter() - started, 0.000001)
    total = successes + failures
    return {
        "url": url,
        "requests": total,
        "successes": successes,
        "failures": failures,
        "failure_reasons": failure_reasons,
        "success_rate_percent": round(successes * 100 / total, 2) if total else 0,
        "throughput_requests_per_second": round(total / elapsed, 2),
        "latency_ms": {
            "p50": round(_percentile(durations, 0.50) or 0, 2),
            "p95": round(_percentile(durations, 0.95) or 0, 2),
            "p99": round(_percentile(durations, 0.99) or 0, 2),
            "p99_9": round(_percentile(durations, 0.999) or 0, 2),
        },
    }


async def _run_local_benchmark(config: GauntletConfig) -> dict:
    async with httpx.AsyncClient(
        limits=config.http_limits,
        timeout=httpx.Timeout(30.0, connect=5.0, pool=30.0),
        trust_env=False,
        follow_redirects=False,
    ) as client:
        baseline = await _benchmark_endpoint(client, BASELINE_URL, config)
        protected = await _benchmark_endpoint(client, PROTECTED_URL, config)
    passed = (
        baseline["success_rate_percent"] >= 99.9
        and protected["success_rate_percent"] >= 99.9
    )
    return {
        "status": "PASS" if passed else "FAIL",
        "key_metric": (
            f"{config.requests_per_endpoint:,} requests per loopback endpoint at "
            f"{config.concurrency} workers; "
            f"baseline {baseline['success_rate_percent']:.2f}%, "
            f"protected {protected['success_rate_percent']:.2f}% HTTP 200"
        ),
        "threshold": "Both loopback endpoints >=99.9% HTTP 200",
        "baseline": baseline,
        "protected": protected,
        "limits": {
            "requests_per_endpoint": config.requests_per_endpoint,
            "max_concurrency": config.concurrency,
            "max_connections": config.http_limits.max_connections,
            "max_keepalive_connections": config.http_limits.max_keepalive_connections,
        },
    }


def _benchmark_stage_name(config: GauntletConfig) -> str:
    return (
        f"Benign {config.requests_per_endpoint:,}-request "
        "loopback keep-alive benchmark"
    )


def _loopback_ports_status() -> dict[int, bool]:
    ports = (3001, 8000, 8181, 10000)
    status = {}
    for port in ports:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                status[port] = True
        except OSError:
            status[port] = False
    return status


def _version_from_candidates(candidates: list[str | Path]) -> str:
    seen: set[str] = set()
    for candidate in candidates:
        candidate_text = str(candidate)
        resolved = shutil.which(candidate_text) or candidate_text
        path = Path(resolved)
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        key = str(path)
        if key in seen or not path.is_file():
            continue
        seen.add(key)
        try:
            completed = subprocess.run(
                [str(path), "--version"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        output = (completed.stdout + "\n" + completed.stderr).strip().splitlines()
        if completed.returncode == 0 and output:
            return output[0][:200]
    return "unavailable"


def _ensure_file_descriptor_capacity(concurrency: int) -> dict:
    required = concurrency * 2 + 128
    if resource is None:
        return {
            "status": "WARN",
            "soft_limit": None,
            "required_limit": required,
            "detail": "RLIMIT_NOFILE is unavailable on this platform",
        }
    soft_limit, hard_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
    target_limit = (
        65_535
        if hard_limit == resource.RLIM_INFINITY
        else min(65_535, hard_limit)
    )
    if soft_limit < required and target_limit >= required:
        try:
            resource.setrlimit(
                resource.RLIMIT_NOFILE,
                (target_limit, hard_limit),
            )
        except (OSError, ValueError) as exc:
            return {
                "status": "FAIL",
                "soft_limit": soft_limit,
                "hard_limit": hard_limit,
                "required_limit": required,
                "detail": f"Could not raise open-file limit: {exc}",
            }
        soft_limit, hard_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
    return {
        "status": "PASS" if soft_limit >= required else "FAIL",
        "soft_limit": soft_limit,
        "hard_limit": hard_limit,
        "required_limit": required,
        "detail": (
            "Open-file limit is sufficient"
            if soft_limit >= required
            else "Increase the open-file limit before running this concurrency"
        ),
    }


async def _run_session_cache_test(config: GauntletConfig, run_id: str) -> dict:
    limits = config.http_limits
    timeout = httpx.Timeout(15.0)
    request_indices = iter(range(config.session_request_count))
    stored = 0
    retrieved = 0
    mismatches = 0
    started = time.perf_counter()
    before_rss = _read_process_rss().get("healing_agent")

    async with httpx.AsyncClient(
        limits=limits,
        timeout=timeout,
        trust_env=False,
    ) as client:
        async def worker() -> None:
            nonlocal stored, retrieved, mismatches
            while True:
                index = next(request_indices, None)
                if index is None:
                    return
                session_id = f"gauntlet-{run_id}-{index}"
                headers = {"X-Session-ID": session_id}
                try:
                    write_response = await client.post(
                        f"{AGENT_URL}/api/sessions/{session_id}",
                        headers=headers,
                        json={"session_id": session_id, "preserved": True},
                    )
                    if write_response.status_code != 200:
                        mismatches += 1
                        continue
                    stored += 1
                    read_response = await client.get(
                        f"{AGENT_URL}/api/sessions/{session_id}",
                        headers=headers,
                    )
                    if read_response.status_code != 200:
                        mismatches += 1
                        continue
                    record = read_response.json()
                    if (
                        not isinstance(record, dict)
                        or record.get("session_id") != session_id
                        or record.get("preserved") is not True
                    ):
                        mismatches += 1
                    else:
                        retrieved += 1
                except (httpx.HTTPError, ValueError):
                    mismatches += 1

        await asyncio.gather(
            *(
                worker()
                for _ in range(
                    min(config.concurrency, config.session_request_count)
                )
            )
        )

    elapsed = max(time.perf_counter() - started, 0.000001)
    after_rss = _read_process_rss().get("healing_agent")
    memory_delta = (
        after_rss - before_rss
        if before_rss is not None and after_rss is not None
        else None
    )
    memory_status = (
        "WARN"
        if memory_delta is None
        else "PASS"
        if memory_delta <= MAX_SESSION_MEMORY_GROWTH_BYTES
        else "FAIL"
    )
    continuity_passed = (
        stored == config.session_request_count
        and retrieved == config.session_request_count
        and mismatches == 0
    )
    status = (
        "FAIL"
        if not continuity_passed or memory_status == "FAIL"
        else "WARN"
        if memory_status == "WARN"
        else "PASS"
    )
    memory_delta_label = (
        "unavailable"
        if memory_delta is None
        else f"{memory_delta / (1024 * 1024):.2f} MiB"
    )
    return {
        "status": status,
        "key_metric": (
            f"{retrieved:,}/{config.session_request_count:,} unique session records retrieved; "
            f"agent RSS delta {memory_delta_label}"
        ),
        "threshold": (
            "100% write/read continuity; agent RSS growth <=512 MiB"
        ),
        "unique_session_headers": config.session_request_count,
        "stored": stored,
        "retrieved": retrieved,
        "mismatches": mismatches,
        "elapsed_seconds": round(elapsed, 3),
        "agent_rss_delta_bytes": memory_delta,
        "memory_status": memory_status,
    }


def _atomic_restore_model(path: Path, contents: bytes) -> None:
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.gauntlet-",
        dir=path.parent,
    )
    try:
        with os.fdopen(descriptor, "wb") as target:
            target.write(contents)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary_name, path)
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)


def _create_alternate_model(model_path: Path, output_path: Path) -> None:
    trainer = PROJECT_ROOT / "ml-pipeline" / "train_model.py"
    completed = subprocess.run(
        [
            sys.executable,
            str(trainer),
            "--samples",
            "2048",
            "--seed",
            "43",
            "--output",
            str(output_path),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        cwd=PROJECT_ROOT,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            "Could not create alternate local ONNX model: "
            f"{completed.stderr[-1000:]}"
        )
    if not output_path.is_file() or _sha256_file(output_path) == _sha256_file(model_path):
        raise RuntimeError("Alternate ONNX model did not produce a different digest")


async def _run_reload_during_traffic(config: GauntletConfig) -> dict:
    worker_count = min(100, config.concurrency)
    traffic_requests_per_reload = worker_count
    requests_started = 0
    requests_succeeded = 0
    requests_failed = 0
    reloads_available = 0
    pointer_swaps = 0
    reload_results = []
    started = time.perf_counter()
    limits = httpx.Limits(
        max_connections=worker_count + 5,
        max_keepalive_connections=worker_count + 5,
    )
    model_path = Path(
        os.environ.get(
            "REVIVOR_MODEL_PATH",
            str(PROJECT_ROOT / "ml-pipeline" / "models" / "active_model.onnx"),
        )
    )
    if not model_path.is_absolute():
        model_path = PROJECT_ROOT / model_path
    original_model = model_path.read_bytes()
    original_digest = hashlib.sha256(original_model).hexdigest()
    model_path.parent.mkdir(parents=True, exist_ok=True)
    alternate_path = None
    model_restored = False

    try:
        with tempfile.TemporaryDirectory(
            prefix="revivor-gauntlet-model-",
            dir=model_path.parent,
        ) as model_temp_dir:
            alternate_path = Path(model_temp_dir) / "alternate_model.onnx"
            _create_alternate_model(model_path, alternate_path)
            alternate_digest = _sha256_file(alternate_path)
            os.replace(alternate_path, model_path)

            async with httpx.AsyncClient(
                limits=limits,
                timeout=httpx.Timeout(60.0),
                trust_env=False,
            ) as client:
                for reload_index in range(5):
                    async def traffic_once(index: int) -> bool:
                        nonlocal requests_started, requests_succeeded, requests_failed
                        requests_started += 1
                        try:
                            response = await client.get(
                                PROTECTED_URL,
                                headers={
                                    "X-Gauntlet-Reload-Traffic":
                                        f"{reload_index}-{index}",
                                },
                            )
                            succeeded = response.status_code == 200
                        except httpx.HTTPError:
                            succeeded = False
                        if succeeded:
                            requests_succeeded += 1
                        else:
                            requests_failed += 1
                        return succeeded

                    async def reload_once() -> dict:
                        try:
                            response = await client.post(
                                f"{AGENT_URL}/api/ml/reload"
                            )
                            try:
                                payload = response.json()
                            except ValueError:
                                payload = {}
                            available = (
                                response.status_code == 200
                                and payload.get("onnx_loaded") is True
                            )
                            observed_target_model = (
                                payload.get("model_version")
                                == f"sha256:{alternate_digest}"
                            )
                            swapped = available and (
                                payload.get("reloaded") is True
                                or observed_target_model
                            )
                            return {
                                "status_code": response.status_code,
                                "onnx_loaded": payload.get("onnx_loaded"),
                                "model_version": payload.get("model_version"),
                                "reloaded": payload.get("reloaded"),
                                "available": available,
                                "pointer_swap": swapped,
                            }
                        except httpx.HTTPError as exc:
                            return {
                                "error": str(exc),
                                "available": False,
                                "pointer_swap": False,
                            }

                    concurrent_results = await asyncio.gather(
                        reload_once(),
                        *(
                            traffic_once(index)
                            for index in range(traffic_requests_per_reload)
                        ),
                    )
                    reload_result = concurrent_results[0]
                    reload_results.append(reload_result)
                    reloads_available += int(reload_result["available"])
                    pointer_swaps += int(reload_result["pointer_swap"])
    finally:
        _atomic_restore_model(model_path, original_model)
        try:
            async with httpx.AsyncClient(
                limits=httpx.Limits(
                    max_connections=2,
                    max_keepalive_connections=2,
                ),
                timeout=httpx.Timeout(60.0),
                trust_env=False,
            ) as restore_client:
                restored = await restore_client.post(f"{AGENT_URL}/api/ml/reload")
                restored.raise_for_status()
                restored_payload = restored.json()
                model_restored = (
                    restored_payload.get("onnx_loaded") is True
                    and restored_payload.get("model_version")
                    == f"sha256:{original_digest}"
                )
        except (httpx.HTTPError, ValueError):
            model_restored = False

    elapsed = max(time.perf_counter() - started, 0.000001)
    success_rate = (
        requests_succeeded * 100 / requests_started if requests_started else 0
    )
    status = (
        "PASS"
        if reloads_available == 5
        and pointer_swaps >= 1
        and model_restored
        and requests_started == 5 * traffic_requests_per_reload
        and requests_failed == 0
        else "WARN"
        if reloads_available == 5
        and pointer_swaps == 0
        and requests_failed == 0
        else "FAIL"
    )
    return {
        "status": status,
        "key_metric": (
            f"{pointer_swaps} model pointer swaps ({reloads_available}/5 "
            "reload endpoint calls healthy) during "
            f"{requests_succeeded:,}/{requests_started:,} successful traffic requests "
            f"({success_rate:.2f}%)"
        ),
        "threshold": (
            "At least one real model swap; 5/5 healthy reload calls; "
            "baseline model restored; 100% concurrent benign traffic succeeds"
        ),
        "reload_results": reload_results,
        "alternate_model_sha256": (
            alternate_digest if "alternate_digest" in locals() else None
        ),
        "baseline_model_sha256": original_digest,
        "baseline_model_restored": model_restored,
        "traffic": {
            "workers": worker_count,
            "requests_per_reload": traffic_requests_per_reload,
            "requests_started": requests_started,
            "requests_succeeded": requests_succeeded,
            "requests_failed": requests_failed,
            "success_rate_percent": round(success_rate, 2),
        },
        "elapsed_seconds": round(elapsed, 3),
    }


async def _run_quarantine_probe() -> dict:
    timeout = httpx.Timeout(40.0)
    async with httpx.AsyncClient(
        limits=httpx.Limits(max_connections=5, max_keepalive_connections=5),
        timeout=timeout,
        trust_env=False,
    ) as client:
        before_response = await client.get(f"{QUARANTINE_URL}/api/captures?limit=1")
        before_response.raise_for_status()
        before = before_response.json()
        probe_response = await client.get(
            f"{ENVOY_BASE_URL}ai/chaos-drill/probe",
            headers={"Host": "revivor-quarantine.local"},
        )
        probe_response.raise_for_status()
        probe = probe_response.json()
        after_response = await client.get(f"{QUARANTINE_URL}/api/captures?limit=1")
        after_response.raise_for_status()
        after = after_response.json()

    canary = probe.get("canary_token")
    captured = any(
        capture.get("canary_token") == canary
        for capture in after.get("captures", [])
    )
    passed = (
        probe_response.headers.get("x-revivor-quarantine", "").lower() == "true"
        and isinstance(canary, str)
        and bool(canary)
        and captured
        and after.get("total", 0) > before.get("total", 0)
    )
    return {
        "status": "PASS" if passed else "FAIL",
        "key_metric": (
            "Benign probe routed to sinkhole; quarantine header and canary "
            f"{'verified' if passed else 'not verified'}"
        ),
        "threshold": "x-revivor-quarantine=true and unique canary capture observed",
        "status_code": probe_response.status_code,
        "quarantine_header": probe_response.headers.get("x-revivor-quarantine"),
        "canary_token": canary,
        "capture_observed": captured,
        "captures_before": before.get("total"),
        "captures_after": after.get("total"),
    }


def _read_process_rss() -> dict[str, int]:
    result: dict[str, int] = {}
    proc = Path("/proc")
    if not proc.is_dir():
        return result
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / "comm").read_text(encoding="utf-8").strip().lower()
            cmdline = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode(
                errors="replace"
            ).lower()
            status = (entry / "status").read_text(encoding="utf-8")
        except OSError:
            continue
        label = None
        if comm == "envoy" or "envoy -c" in cmdline:
            label = "envoy"
        elif comm == "revivor-agent" or "revivor-agent" in cmdline:
            label = "healing_agent"
        elif "uvicorn" in cmdline and "app:app" in cmdline:
            label = "fastapi"
        if label is None:
            continue
        match = re.search(r"^VmRSS:\s+(\d+)\s+kB$", status, re.MULTILINE)
        if match:
            result[label] = int(match.group(1)) * 1024
    return result


class _RssSampler:
    def __init__(self) -> None:
        self.started = _read_process_rss()
        self.peak = dict(self.started)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._sample, daemon=True)

    def _sample(self) -> None:
        while not self._stop.wait(0.25):
            for name, rss in _read_process_rss().items():
                self.peak[name] = max(rss, self.peak.get(name, 0))

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> dict:
        self._stop.set()
        self._thread.join(timeout=2)
        final = _read_process_rss()
        names = {"envoy", "healing_agent", "fastapi"}
        measurements = {}
        for name in sorted(names):
            start_rss = self.started.get(name)
            end_rss = final.get(name)
            measurements[name] = {
                "start_rss_bytes": start_rss,
                "peak_rss_bytes": max(self.peak.get(name, 0), end_rss or 0) or None,
                "end_rss_bytes": end_rss,
                "delta_rss_bytes": (
                    end_rss - start_rss
                    if start_rss is not None and end_rss is not None
                    else None
                ),
            }
        return measurements


def _system_fingerprint(config: GauntletConfig) -> dict:
    cpu_model = "unknown"
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.lower().startswith(("model name", "hardware")):
                cpu_model = line.partition(":")[2].strip() or cpu_model
                break

    total_ram_bytes = None
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        match = re.search(r"^MemTotal:\s+(\d+)\s+kB$", meminfo.read_text(), re.MULTILINE)
        if match:
            total_ram_bytes = int(match.group(1)) * 1024

    def manifest_binary_path(component_name: str) -> Path | None:
        try:
            manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        artifacts = manifest.get("artifacts") if isinstance(manifest, dict) else None
        record = None
        if isinstance(artifacts, dict):
            record = artifacts.get(component_name)
        elif isinstance(artifacts, list):
            expected_component = {
                "envoy_proxy": "Envoy binary",
            }.get(component_name, component_name)
            record = next(
                (
                    item
                    for item in artifacts
                    if isinstance(item, dict)
                    and item.get("component") == expected_component
                ),
                None,
            )
        if not isinstance(record, dict):
            return None
        configured_path = record.get("path")
        if not isinstance(configured_path, str) or not configured_path:
            return None
        path = Path(configured_path)
        if path.is_absolute():
            return path
        if (PROJECT_ROOT / path).is_file():
            return PROJECT_ROOT / path
        located = shutil.which(configured_path)
        return Path(located) if located else PROJECT_ROOT / path

    manifest_envoy = manifest_binary_path("envoy_proxy")
    envoy_candidates = (
        ([manifest_envoy] if manifest_envoy else [])
        + [Path("/usr/local/bin/envoy")]
        + ([Path(shutil.which("envoy"))] if shutil.which("envoy") else [])
    )
    envoy_version = _version_from_candidates(envoy_candidates)
    rust_candidates = []
    rust_on_path = shutil.which("rustc")
    if rust_on_path:
        rust_candidates.append(Path(rust_on_path))
    rust_candidates.append(Path.home() / ".cargo" / "bin" / "rustc")
    rust_toolchain = _version_from_candidates(rust_candidates)
    environment = {
        "platform": platform.platform(),
        "architecture": platform.machine(),
        "cpu_model": cpu_model,
        "cpu_core_count": os.cpu_count(),
        "total_ram_bytes": total_ram_bytes,
        "kernel_release": platform.release(),
        "envoy_version": envoy_version,
        "rust_toolchain": rust_toolchain,
        "python_version": platform.python_version(),
        "fixed_prng_seed": 24301,
        "traffic_scope": ["127.0.0.1:8000", "127.0.0.1:10000"],
        "requests_per_benchmark_endpoint": config.requests_per_endpoint,
        "session_request_count": config.session_request_count,
        "concurrency": config.concurrency,
    }
    environment["fingerprint_sha256"] = hashlib.sha256(
        canonical_json(environment).encode("utf-8")
    ).hexdigest()
    return environment


def _stage_row(stage: int, name: str, result: dict) -> dict:
    return {
        "stage": stage,
        "test_name": name,
        "key_metric": result["key_metric"],
        "threshold": result["threshold"],
        "status": result["status"],
        "details": result,
    }


def _render_scorecard_pdf(report_id: str, stages: list[dict]) -> bytes:
    lines = [
        "Revivor Bounded Gauntlet Report",
        f"Report ID: {report_id}",
        "Profile: strictly loopback-only, benign verification and load test.",
        "",
    ]
    for row in stages:
        control = f"REV-GA-{row['stage']:02d}"
        lines.extend(
            textwrap.wrap(
                f"Stage {row['stage']}: {row['test_name']} | "
                f"Metric: {row['key_metric']} | Threshold: {row['threshold']}",
                width=100,
                break_long_words=True,
                break_on_hyphens=False,
            )
        )
        lines.append(f"{control} {row['test_name']} {row['status']}")
        lines.append("")

    writer = PdfWriter()
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    font_reference = writer._add_object(font)
    for offset in range(0, len(lines), 58):
        page = writer.add_blank_page(width=612, height=792)
        page[NameObject("/Resources")] = DictionaryObject(
            {
                NameObject("/Font"): DictionaryObject(
                    {NameObject("/F1"): font_reference}
                )
            }
        )
        page_lines = lines[offset : offset + 58]
        commands = ["BT /F1 8 Tf 36 760 Td 12 TL"]
        for line in page_lines:
            ascii_line = line.encode("ascii", errors="replace").decode("ascii")
            escaped = (
                ascii_line.replace("\\", "\\\\")
                .replace("(", "\\(")
                .replace(")", "\\)")
            )
            commands.append(f"({escaped}) Tj T*")
        commands.append("ET")
        stream = DecodedStreamObject()
        stream.set_data(" ".join(commands).encode("ascii"))
        page[NameObject("/Contents")] = writer._add_object(stream)
    output = BytesIO()
    writer.write(output)
    return output.getvalue()


def _make_payload(
    report_id: str,
    generated_utc: str,
    stages: list[dict],
    environment: dict,
) -> dict:
    statuses = {
        f"REV-GA-{row['stage']:02d}": row["status"]
        for row in stages
    }
    return {
        "schema_version": "1.0",
        "report_id": report_id,
        "generated_utc": generated_utc,
        "profile": "strict-loopback-benign",
        "environment": environment,
        "stages": stages,
        "visible_content": {
            "control_statuses": statuses,
            "sha256_hashes": [],
        },
    }


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as target:
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
        os.chmod(temp_name, 0o600)
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def _run_report_verifier(path: Path, public_key: Path) -> dict:
    verifier = PROJECT_ROOT / "verify_report.py"
    completed = subprocess.run(
        [
            sys.executable,
            str(verifier),
            str(path),
            "--public-key",
            str(public_key),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        cwd=PROJECT_ROOT,
    )
    output = (completed.stdout + completed.stderr).strip()
    return {
        "exit_code": completed.returncode,
        "output": output,
        "signature_valid": (
            completed.returncode == 0 and "SIGNATURE: VALID" in output
        ),
    }


async def _run_gauntlet(config: GauntletConfig) -> dict:
    started_at = time.perf_counter()
    generated_utc = datetime.now(timezone.utc).isoformat()
    report_id = str(uuid4())
    environment = _system_fingerprint(config)
    memory = _RssSampler()
    memory.start()
    stages: list[dict] = []
    try:
        try:
            integrity = _verify_integrity()
        except (OSError, ValueError) as exc:
            integrity = {
                "status": "FAIL",
                "key_metric": f"Integrity verification could not complete: {exc}",
                "threshold": "Valid manifest with all five core artifacts",
            }
        stages.append(_stage_row(1, "Supply-chain integrity & tamper gate", integrity))

        ports = _loopback_ports_status()
        file_descriptors = _ensure_file_descriptor_capacity(config.concurrency)
        benchmark_ready = (
            ports[8000]
            and ports[10000]
            and file_descriptors["status"] == "PASS"
        )
        if benchmark_ready:
            benchmark = await _run_local_benchmark(config)
            benchmark["file_descriptor_limit"] = file_descriptors
        else:
            benchmark = {
                "status": "FAIL",
                "key_metric": (
                    "Loopback services unavailable or open-file limit insufficient; "
                    "benchmark was not started"
                ),
                "threshold": "127.0.0.1:8000 and :10000 listening; sufficient file descriptors",
                "service_ports": ports,
                "file_descriptor_limit": file_descriptors,
            }
        stages.append(
            _stage_row(
                2,
                _benchmark_stage_name(config),
                benchmark,
            )
        )

        if ports[8181]:
            session_test = await _run_session_cache_test(config, report_id)
        else:
            session_test = {
                "status": "FAIL",
                "key_metric": "Rust agent on 127.0.0.1:8181 is unavailable",
                "threshold": "100% unique X-Session-ID write/read continuity",
            }
        stages.append(
            _stage_row(3, "Unique session-header continuity & RSS bound", session_test)
        )

        if ports[8181] and ports[10000]:
            try:
                reload_test = await _run_reload_during_traffic(config)
            except (OSError, RuntimeError, ValueError, httpx.HTTPError) as exc:
                reload_test = {
                    "status": "FAIL",
                    "key_metric": f"Live model reload check failed: {exc}",
                    "threshold": (
                        "A model swap and restoration; five healthy reload calls; "
                        "no failed concurrent traffic"
                    ),
                }
        else:
            reload_test = {
                "status": "FAIL",
                "key_metric": "Rust agent or Envoy loopback service is unavailable",
                "threshold": "A model swap and restoration with traffic during reload",
            }
        stages.append(
            _stage_row(4, "ONNX hot reload during benign traffic", reload_test)
        )

        if ports[3001] and ports[10000]:
            try:
                quarantine_test = await _run_quarantine_probe()
            except (httpx.HTTPError, ValueError) as exc:
                quarantine_test = {
                    "status": "FAIL",
                    "key_metric": f"Loopback quarantine verification failed: {exc}",
                    "threshold": "Quarantine header and canary capture verified",
                }
        else:
            quarantine_test = {
                "status": "FAIL",
                "key_metric": "Envoy or quarantine service is unavailable",
                "threshold": "Quarantine endpoint and Envoy listener are healthy",
            }
        stages.append(
            _stage_row(5, "Benign quarantine routing & canary capture", quarantine_test)
        )

        stages.append(_stage_row(7, "Environment fingerprint", {
            "status": "PASS",
            "key_metric": (
                "Host hardware, runtime versions, fixed seed, and benchmark limits "
                "recorded"
            ),
            "threshold": "Environment fingerprint included in signed payload",
        }))

        private_key = os.environ.get(
            "REVIVOR_SIGNING_PRIVATE_KEY",
            str(PROJECT_ROOT / "certs" / "revivor_signing_private.pem"),
        )
        public_key = Path(os.environ.get(
            "REVIVOR_SIGNING_PUBLIC_KEY",
            str(PROJECT_ROOT / "certs" / "revivor_signing_public.pem"),
        ))
        if not public_key.is_absolute():
            public_key = PROJECT_ROOT / public_key

        stage6 = {
            "stage": 6,
            "test_name": "Ed25519 report signing & tamper verification",
            "key_metric": "Signing and tamper gates not verified",
            "threshold": "Valid signature and modified evidence rejected",
            "status": "PASS",
        }
        report_generated = False
        try:
            provisional = [*stages[:5], stage6, stages[5]]
            provisional_payload = _make_payload(
                report_id, generated_utc, provisional, environment
            )
            raw_pdf = _render_scorecard_pdf(report_id, provisional)
            signed_pdf, evidence = sign_pdf_bytes(
                raw_pdf,
                provisional_payload,
                private_key,
                public_key,
            )
            pdf_verification = verify_report_bytes(signed_pdf, "gauntlet_report.pdf", public_key)
            with tempfile.TemporaryDirectory(
                prefix="revivor-gauntlet-signature-"
            ) as verifier_dir:
                verifier_root = Path(verifier_dir)
                pdf_candidate = verifier_root / "gauntlet_report.pdf"
                pdf_candidate.write_bytes(signed_pdf)
                pdf_cli_verification = _run_report_verifier(
                    pdf_candidate,
                    public_key,
                )
            tampered = dict(evidence)
            canonical_payload = tampered["canonical_payload"]
            if '"status":"PASS"' not in canonical_payload:
                raise ValueError("Signed payload has no PASS status to tamper-test")
            tampered["canonical_payload"] = canonical_payload.replace(
                '"status":"PASS"', '"status":"FAIL"', 1
            )
            tamper_result = verify_report_bytes(
                json.dumps(tampered).encode("utf-8"),
                "gauntlet_report.evidence.json",
                public_key,
            )
            with tempfile.TemporaryDirectory(
                prefix="revivor-gauntlet-tamper-"
            ) as tamper_dir:
                tampered_bundle = Path(tamper_dir) / "tampered.evidence.json"
                tampered_bundle.write_text(
                    json.dumps(tampered),
                    encoding="utf-8",
                )
                tamper_cli_verification = _run_report_verifier(
                    tampered_bundle,
                    public_key,
                )
            signing_passed = (
                pdf_verification["valid"]
                and pdf_verification["pdf_metadata_signature"] == "VALID"
                and pdf_verification["visible_content_consistency"] == "VERIFIED"
                and not tamper_result["valid"]
                and pdf_cli_verification["signature_valid"]
                and tamper_cli_verification["exit_code"] != 0
            )
            stage6 = {
                **stage6,
                "status": "PASS" if signing_passed else "FAIL",
                "key_metric": (
                    "PDF signature and visible content verified; "
                    f"tampered evidence {'rejected' if not tamper_result['valid'] else 'accepted'}"
                ),
                "details": {
                    "pdf_verification": pdf_verification,
                    "pdf_cli_verification": pdf_cli_verification,
                    "tamper_verification": tamper_result,
                    "tamper_cli_verification": tamper_cli_verification,
                },
            }
            final_stages = [*stages[:5], stage6, stages[5]]
            final_payload = _make_payload(
                report_id, generated_utc, final_stages, environment
            )
            final_raw_pdf = _render_scorecard_pdf(report_id, final_stages)
            final_pdf, final_evidence = sign_pdf_bytes(
                final_raw_pdf,
                final_payload,
                private_key,
                public_key,
            )
            final_pdf_verification = verify_report_bytes(
                final_pdf, "gauntlet_report.pdf", public_key
            )
            if not final_pdf_verification["valid"]:
                raise ValueError(
                    "Final signed PDF failed verification: "
                    f"{final_pdf_verification['issues']}"
                )
            SCORECARD_DIR.mkdir(parents=True, exist_ok=True)
            _write_private(PDF_PATH, final_pdf)
            _write_private(
                EVIDENCE_PATH,
                (json.dumps(final_evidence, indent=2, ensure_ascii=False) + "\n").encode(),
            )
            report_generated = True
            stage6["details"]["final_pdf_verification"] = final_pdf_verification
        except (OSError, RuntimeError, ValueError) as exc:
            logger.exception("Gauntlet report signing failed")
            stage6 = {
                **stage6,
                "status": "FAIL",
                "key_metric": f"Report signing or verification failed: {exc}",
            }

        final_stages = [*stages[:5], stage6, stages[5]]
        memory_usage = memory.stop()
        elapsed = round(time.perf_counter() - started_at, 3)
        peak_rss = sum(
            measurement["peak_rss_bytes"] or 0
            for measurement in memory_usage.values()
        )
        verdict = (
            "READY FOR PRODUCTION HARDENING"
            if all(row["status"] == "PASS" for row in final_stages)
            else "BLOCKED — ISSUES FOUND"
        )
        scorecard = {
            "schema_version": "1.0",
            "report_id": report_id,
            "generated_utc": generated_utc,
            "elapsed_seconds": elapsed,
            "memory_rss": memory_usage,
            "peak_rss_bytes_across_processes": peak_rss or None,
            "signature_status": stage6["status"],
            "verdict": verdict,
            "profile": "strict-loopback-benign",
            "stages": final_stages,
            "outputs": {
                "scorecard_json": str(SCORECARD_PATH),
                "signed_pdf": str(PDF_PATH) if report_generated else None,
                "evidence_json": str(EVIDENCE_PATH) if report_generated else None,
            },
            "environment": environment,
        }
        SCORECARD_DIR.mkdir(parents=True, exist_ok=True)
        _write_private(
            SCORECARD_PATH,
            (json.dumps(scorecard, indent=2, ensure_ascii=False) + "\n").encode(),
        )
        _print_scorecard(scorecard)
        return scorecard
    finally:
        if memory._thread.is_alive():
            memory.stop()


def _print_scorecard(scorecard: dict) -> None:
    headers = ("Stage", "Test Name", "Key Metric", "Threshold", "Status")
    rows = [
        (
            str(row["stage"]),
            row["test_name"],
            row["key_metric"],
            row["threshold"],
            row["status"],
        )
        for row in scorecard["stages"]
    ]
    widths = [
        max(len(headers[index]), *(len(row[index]) for row in rows))
        for index in range(len(headers))
    ]
    print(" | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))))
    print("-+-".join("-" * width for width in widths))
    for row in rows:
        print(" | ".join(row[i].ljust(widths[i]) for i in range(len(headers))))
    print(f"\nElapsed: {scorecard['elapsed_seconds']:.2f}s")
    peak = scorecard["peak_rss_bytes_across_processes"]
    print(
        "Peak total RSS across tracked services: "
        f"{peak if peak is not None else 'unavailable'} bytes"
    )
    print(f"Ed25519 report verification: {scorecard['signature_status']}")
    print(f"Scorecard: {scorecard['outputs']['scorecard_json']}")
    print(f"PDF: {scorecard['outputs']['signed_pdf'] or 'not generated'}")
    print(f"Evidence: {scorecard['outputs']['evidence_json'] or 'not generated'}")
    print(f"Overall: {scorecard['verdict']}")


def run_gauntlet(
    requests: int = DEFAULT_BENCHMARK_REQUESTS,
    concurrency: int = MAX_CONCURRENCY,
    session_requests: int = DEFAULT_SESSION_REQUESTS,
) -> dict:
    if not _run_lock.acquire(blocking=False):
        raise GauntletAlreadyRunning("A gauntlet run is already in progress.")
    try:
        config = GauntletConfig(
            requests_per_endpoint=requests,
            concurrency=concurrency,
            session_request_count=session_requests,
        )
        return asyncio.run(_run_gauntlet(config))
    finally:
        _run_lock.release()


def _parse_args() -> GauntletConfig:
    parser = argparse.ArgumentParser(
        description="Run benign Revivor verification against loopback services only."
    )
    parser.add_argument(
        "--requests",
        type=int,
        default=DEFAULT_BENCHMARK_REQUESTS,
        help=f"Requests per benchmark endpoint (max {MAX_REQUESTS}).",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=MAX_CONCURRENCY,
        help=f"Concurrent workers (max {MAX_CONCURRENCY}).",
    )
    parser.add_argument(
        "--session-requests",
        type=int,
        default=DEFAULT_SESSION_REQUESTS,
        help=f"Unique session keys to test (max {MAX_REQUESTS}).",
    )
    arguments = parser.parse_args()
    try:
        return GauntletConfig(
            requests_per_endpoint=arguments.requests,
            concurrency=arguments.concurrency,
            session_request_count=arguments.session_requests,
        )
    except ValueError as exc:
        parser.error(str(exc))
        raise AssertionError("argparse.error always exits")


if __name__ == "__main__":
    try:
        config = _parse_args()
        result = run_gauntlet(
            config.requests_per_endpoint,
            config.concurrency,
            config.session_request_count,
        )
    except GauntletAlreadyRunning as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2) from exc
    raise SystemExit(0 if result["verdict"] == "READY FOR PRODUCTION HARDENING" else 1)
