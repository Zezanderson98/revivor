import unittest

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