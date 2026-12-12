from __future__ import annotations

import argparse
import json
import math
import os
import tempfile
from pathlib import Path
from typing import Sequence

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper
from onnx.reference import ReferenceEvaluator


FEATURE_NAMES = (
    "exec_count",
    "outbound_connections",
    "unique_processes",
    "denied_events",
    "events_per_minute",
)
MINIMUM_SAMPLES = 32
MAXIMUM_SAMPLES = 100_000
MAXIMUM_LINE_BYTES = 4096
DEFAULT_SAMPLE_COUNT = 2048
DEFAULT_SEED = 42
DEFAULT_MODEL_PATH = Path(__file__).resolve().parent / "models" / "active_model.onnx"


def synthetic_baseline(sample_count: int, seed: int) -> np.ndarray:
    if sample_count < MINIMUM_SAMPLES or sample_count > MAXIMUM_SAMPLES:
        raise ValueError(
            f"sample count must be between {MINIMUM_SAMPLES} and {MAXIMUM_SAMPLES}"
        )
    rates = np.asarray([5.0, 2.0, 2.0, 0.1, 9.0], dtype=np.float32)
    return np.random.default_rng(seed).poisson(
        rates, size=(sample_count, len(FEATURE_NAMES))
    ).astype(np.float32)


def load_feature_rows(path: Path, minimum_samples: int) -> np.ndarray:
    samples: list[list[float]] = []
    with path.open("rb") as source:
        for line_number, raw_line in enumerate(source, start=1):
            if len(raw_line) > MAXIMUM_LINE_BYTES:
                raise ValueError(f"{path}:{line_number}: row exceeds size limit")
            if not raw_line.strip():
                continue
            try:
                row = json.loads(raw_line)
            except json.JSONDecodeError as error:
                raise ValueError(f"{path}:{line_number}: invalid JSON") from error
            if not isinstance(row, dict) or set(row) != set(FEATURE_NAMES):
                raise ValueError(
                    f"{path}:{line_number}: expected exactly these numeric fields: "
                    + ", ".join(FEATURE_NAMES)
                )
            values = []
            for name in FEATURE_NAMES:
                value = row[name]
                if (
                    isinstance(value, bool)
                    or not isinstance(value, (int, float))
                    or not math.isfinite(value)
                    or value < 0
                ):
                    raise ValueError(
                        f"{path}:{line_number}: {name} must be a finite, non-negative number"
                    )
                values.append(float(value))
            samples.append(values)
            if len(samples) > MAXIMUM_SAMPLES:
                raise ValueError(f"{path}: exceeds {MAXIMUM_SAMPLES} rows")

    if len(samples) < minimum_samples:
        raise ValueError(
            f"{path}: at least {minimum_samples} rows are required"
        )
    return np.asarray(samples, dtype=np.float32)


def load_approved_baseline(path: Path) -> np.ndarray:
    return load_feature_rows(path, MINIMUM_SAMPLES)


def load_denied_samples(path: Path) -> np.ndarray:
    if not path.exists():
        return np.empty((0, len(FEATURE_NAMES)), dtype=np.float32)
    return load_feature_rows(path, 1)


def build_model(
    samples: np.ndarray, denied_samples: np.ndarray | None = None
) -> tuple[onnx.ModelProto, dict]:
    if samples.ndim != 2 or samples.shape[1] != len(FEATURE_NAMES):
        raise ValueError(f"baseline must have {len(FEATURE_NAMES)} feature columns")
    if samples.shape[0] < MINIMUM_SAMPLES:
        raise ValueError(f"baseline must contain at least {MINIMUM_SAMPLES} samples")
    if not np.isfinite(samples).all() or (samples < 0).any():
        raise ValueError("baseline values must be finite and non-negative")

    mean = samples.mean(axis=0).astype(np.float32)
    scale = np.maximum(samples.std(axis=0), 0.5).astype(np.float32)
    scores = np.square((samples - mean) / scale).mean(axis=1)
    threshold = float(np.quantile(scores, 0.995))
    denied_count = 0
    if denied_samples is not None and denied_samples.size:
        if denied_samples.ndim != 2 or denied_samples.shape[1] != len(FEATURE_NAMES):
            raise ValueError(f"denied samples must have {len(FEATURE_NAMES)} feature columns")
        if not np.isfinite(denied_samples).all() or (denied_samples < 0).any():
            raise ValueError("denied sample values must be finite and non-negative")
        denied_scores = np.square((denied_samples - mean) / scale).mean(axis=1)
        normal_floor = float(np.quantile(scores, 0.95))
        denied_ceiling = float(np.quantile(denied_scores, 0.05))
        threshold = max(normal_floor, min(threshold, denied_ceiling))
        denied_count = int(denied_samples.shape[0])

    initializers = [
        numpy_helper.from_array(mean, name="baseline_mean"),
        numpy_helper.from_array(scale, name="baseline_scale"),
        numpy_helper.from_array(np.asarray(threshold, dtype=np.float32), name="threshold"),
    ]
    nodes = [
        helper.make_node("Sub", ["features", "baseline_mean"], ["centered"]),
        helper.make_node("Div", ["centered", "baseline_scale"], ["normalized"]),
        helper.make_node("Mul", ["normalized", "normalized"], ["squared"]),
        helper.make_node(
            "ReduceMean", ["squared"], ["anomaly_score"], axes=[1], keepdims=0
        ),
        helper.make_node("Greater", ["anomaly_score", "threshold"], ["anomaly_bool"]),
        helper.make_node(
            "Cast", ["anomaly_bool"], ["is_anomaly"], to=TensorProto.INT64
        ),
    ]
    graph = helper.make_graph(
        nodes,
        "revivor_behavioral_baseline",
        [
            helper.make_tensor_value_info(
                "features", TensorProto.FLOAT, [None, len(FEATURE_NAMES)]
            )
        ],
        [
            helper.make_tensor_value_info("anomaly_score", TensorProto.FLOAT, [None]),
            helper.make_tensor_value_info("is_anomaly", TensorProto.INT64, [None]),
        ],
        initializer=initializers,
    )
    model = helper.make_model(
        graph,
        producer_name="revivor",
        opset_imports=[helper.make_opsetid("", 17)],
    )
    model.ir_version = 9
    onnx.checker.check_model(model)
    metadata = {
        "feature_names": list(FEATURE_NAMES),
        "sample_count": int(samples.shape[0]),
        "denied_sample_count": denied_count,
        "mean": mean.tolist(),
        "scale": scale.tolist(),
        "threshold": threshold,
    }
    return model, metadata


def validate_model(path: Path, metadata: dict) -> None:
    session = ReferenceEvaluator(str(path))
    drift_sample = np.asarray(
        [metadata["mean"][index] + 100 * metadata["scale"][index]
         for index in range(len(FEATURE_NAMES))],
        dtype=np.float32,
    ).reshape(1, -1)
    scores, labels = session.run(None, {"features": drift_sample})
    if scores.shape != (1,) or labels.shape != (1,) or int(labels[0]) != 1:
        raise ValueError("exported ONNX model failed its drift-detection smoke test")


def write_model_atomically(model: onnx.ModelProto, output: Path, metadata: dict) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{output.name}.", suffix=".tmp", dir=output.parent
    )
    os.close(descriptor)
    temporary_path = Path(temporary_name)
    try:
        onnx.save_model(model, temporary_path)
        validate_model(temporary_path, metadata)
        os.replace(temporary_path, output)
    finally:
        temporary_path.unlink(missing_ok=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Train and export Revivor's local behavioral baseline model."
    )
    parser.add_argument(
        "--baseline-jsonl",
        type=Path,
        help="use reviewed baseline rows instead of generated synthetic data",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_MODEL_PATH,
        help="ONNX output path (default: ml-pipeline/models/active_model.onnx)",
    )
    parser.add_argument(
        "--denied-jsonl",
        type=Path,
        default=Path(__file__).resolve().parent / "data" / "captured_denials.jsonl",
        help="optional feature rows from explicit LSM denials used to calibrate the threshold",
    )
    parser.add_argument("--samples", type=int, default=DEFAULT_SAMPLE_COUNT)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = parser.parse_args(argv)

    try:
        samples = (
            load_approved_baseline(args.baseline_jsonl)
            if args.baseline_jsonl
            else synthetic_baseline(args.samples, args.seed)
        )
        denied_samples = load_denied_samples(args.denied_jsonl)
        model, metadata = build_model(samples, denied_samples)
        write_model_atomically(model, args.output, metadata)
        version_path = args.output.parent / "model_v1.onnx"
        if not version_path.exists():
            write_model_atomically(model, version_path, metadata)
    except (OSError, ValueError) as error:
        parser.error(str(error))

    print(
        f"Exported {args.output} using {metadata['sample_count']} baseline samples and "
        f"{metadata['denied_sample_count']} LSM denial samples; "
        f"anomaly threshold={metadata['threshold']:.6f}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
