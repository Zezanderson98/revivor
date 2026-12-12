from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
from onnx.reference import ReferenceEvaluator

from train_model import (
    FEATURE_NAMES,
    build_model,
    load_approved_baseline,
    synthetic_baseline,
    write_model_atomically,
)
from retrain_daemon import publish_model


class TrainModelTests(unittest.TestCase):
    def test_exported_model_flags_extreme_behavioral_drift(self) -> None:
        samples = synthetic_baseline(128, 7)
        model, metadata = build_model(samples)
        with tempfile.TemporaryDirectory() as temporary_directory:
            output = Path(temporary_directory) / "model.onnx"
            write_model_atomically(model, output, metadata)
            session = ReferenceEvaluator(str(output))
            sample = np.asarray(
                [[value + 100 * scale for value, scale in zip(metadata["mean"], metadata["scale"])]],
                dtype=np.float32,
            )
            _, labels = session.run(None, {"features": sample})
        self.assertEqual(int(labels[0]), 1)

    def test_loader_rejects_missing_or_non_finite_features(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "baseline.jsonl"
            valid_row = {name: 0 for name in FEATURE_NAMES}
            rows = [valid_row.copy() for _ in range(32)]
            rows[-1]["exec_count"] = float("nan")
            path.write_text(
                "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "finite, non-negative"):
                load_approved_baseline(path)

            rows[-1] = {"exec_count": 1}
            path.write_text(
                "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "expected exactly"):
                load_approved_baseline(path)

    def test_retraining_publishes_versioned_and_active_models(self) -> None:
        samples = synthetic_baseline(128, 9)
        denied_samples = np.empty((0, len(FEATURE_NAMES)), dtype=np.float32)
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_dir = Path(temporary_directory)
            first = publish_model(samples, denied_samples, output_dir)
            second = publish_model(samples, denied_samples, output_dir)
            active = output_dir / "active_model.onnx"
            self.assertEqual(first.name, "model_v2.onnx")
            self.assertEqual(second.name, "model_v3.onnx")
            self.assertEqual(active.read_bytes(), second.read_bytes())

    def test_explicit_denials_calibrate_the_anomaly_threshold(self) -> None:
        samples = synthetic_baseline(2048, 11)
        baseline_model, baseline_metadata = build_model(samples)
        del baseline_model
        mean = samples.mean(axis=0)
        scale = np.maximum(samples.std(axis=0), 0.5)
        denied_samples = (mean + 1.5 * scale).astype(np.float32).reshape(1, -1)
        _, calibrated_metadata = build_model(samples, denied_samples)
        self.assertEqual(calibrated_metadata["denied_sample_count"], 1)
        self.assertLessEqual(
            calibrated_metadata["threshold"], baseline_metadata["threshold"]
        )


if __name__ == "__main__":
    unittest.main()
