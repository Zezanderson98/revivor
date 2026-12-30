import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class GenerateManifestTests(unittest.TestCase):
    def test_cli_discovers_build_artifacts_and_writes_hashes(self):
        project_root = Path(__file__).resolve().parents[1]
        script = project_root / "generate_manifest.py"
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            expected = {
                "proxy_wasm_filter": ("build/filter.wasm", b"wasm"),
                "ebpf_lsm_program": ("build/guard.bpf.o", b"ebpf"),
                "onnx_drift_model": ("models/drift.onnx", b"onnx"),
            }
            for relative_path, content in expected.values():
                artifact = root / relative_path
                artifact.parent.mkdir(parents=True, exist_ok=True)
                artifact.write_bytes(content)

            output = root / "generated.json"
            result = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "--project-dir",
                    str(root),
                    "--output",
                    str(output),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            manifest = json.loads(output.read_text(encoding="utf-8"))

        self.assertEqual(manifest["schema_version"], "1.0")
        self.assertTrue(manifest["generated_utc"].endswith("Z"))
        self.assertEqual(
            set(manifest["artifacts"]),
            {
                "envoy_proxy",
                "healing_daemon",
                "proxy_wasm_filter",
                "ebpf_lsm_program",
                "onnx_drift_model",
            },
        )
        for component, (relative_path, content) in expected.items():
            record = manifest["artifacts"][component]
            self.assertEqual(record["path"], str((root / relative_path).resolve()))
            self.assertEqual(
                record["expected_sha256"], hashlib.sha256(content).hexdigest()
            )
            self.assertIs(record["required"], True)
        self.assertIn("[OK] proxy_wasm_filter:", result.stdout)
        self.assertRegex(result.stdout, r"\[(OK|WARN)\] envoy_proxy:")


if __name__ == "__main__":
    unittest.main()
