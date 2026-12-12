from __future__ import annotations

import argparse
import logging
import os
import re
import shutil
import tempfile
import time
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Sequence

import onnx

from train_model import (
    build_model,
    load_approved_baseline,
    load_denied_samples,
    validate_model,
)


LOGGER = logging.getLogger("revivor.retrain")
VERSION_PATTERN = re.compile(r"model_v([0-9]+)\.onnx")


def publish_model(samples, denied_samples, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    model, metadata = build_model(samples, denied_samples)
    versions = [
        int(match.group(1))
        for path in output_dir.glob("model_v*.onnx")
        if (match := VERSION_PATTERN.fullmatch(path.name))
    ]
    version_path = output_dir / f"model_v{max(versions, default=1) + 1}.onnx"

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".revivor-model-", suffix=".tmp", dir=output_dir
    )
    os.close(descriptor)
    temporary_path = Path(temporary_name)
    active_temporary: Path | None = None
    try:
        onnx.save_model(model, temporary_path)
        validate_model(temporary_path, metadata)
        os.replace(temporary_path, version_path)

        descriptor, active_name = tempfile.mkstemp(
            prefix=".model-active-", suffix=".tmp", dir=output_dir
        )
        os.close(descriptor)
        active_temporary = Path(active_name)
        shutil.copyfile(version_path, active_temporary)
        os.replace(active_temporary, output_dir / "active_model.onnx")
    finally:
        temporary_path.unlink(missing_ok=True)
        if active_temporary is not None:
            active_temporary.unlink(missing_ok=True)
    return version_path


def source_signature(*paths: Path) -> tuple[tuple[int, int] | None, ...]:
    signatures = []
    for path in paths:
        try:
            stat = path.stat()
        except FileNotFoundError:
            signatures.append(None)
        else:
            signatures.append((stat.st_size, stat.st_mtime_ns))
    return tuple(signatures)


def load_training_data(baseline_path: Path, denied_path: Path):
    samples = load_approved_baseline(baseline_path)
    denied_samples = load_denied_samples(denied_path)
    return samples, denied_samples


def run_once(source: Path, denied_source: Path, output_dir: Path) -> Path:
    samples, denied_samples = load_training_data(source, denied_source)
    return publish_model(samples, denied_samples, output_dir)


def run_daemon(
    source: Path, denied_source: Path, output_dir: Path, poll_seconds: float
) -> None:
    sources = (source, denied_source)
    last_signature: tuple[tuple[int, int] | None, ...] | None = None
    pending: Future[Path] | None = None
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="revivor-retrain") as worker:
        while True:
            if pending is not None and pending.done():
                try:
                    published = pending.result()
                except Exception:
                    LOGGER.exception("asynchronous model retraining failed")
                else:
                    LOGGER.info("published model version %s", published.name)
                pending = None

            signature = source_signature(*sources)
            if any(part is not None for part in signature):
                if signature != last_signature and pending is None:
                    last_signature = signature
                    try:
                        samples, denied_samples = load_training_data(
                            source, denied_source
                        )
                    except (OSError, ValueError):
                        LOGGER.exception("training data is invalid; retaining active model")
                    else:
                        LOGGER.info(
                            "queued asynchronous retraining from %d baseline rows and "
                            "%d explicit-denial rows",
                            len(samples),
                            len(denied_samples),
                        )
                        pending = worker.submit(
                            publish_model, samples, denied_samples, output_dir
                        )
            elif last_signature is not None:
                LOGGER.warning("training data disappeared; retaining active model")
                last_signature = None
            time.sleep(poll_seconds)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Watch reviewed baseline and explicit LSM-denial feature files, then "
            "asynchronously publish validated ONNX versions."
        )
    )
    parser.add_argument(
        "--baseline-jsonl",
        type=Path,
        default=Path(__file__).resolve().parent / "data" / "approved_baseline.jsonl",
    )
    parser.add_argument(
        "--denied-jsonl",
        type=Path,
        default=Path(__file__).resolve().parent / "data" / "captured_denials.jsonl",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "models",
    )
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    parser.add_argument(
        "--once",
        action="store_true",
        help="train and publish one model, then exit",
    )
    args = parser.parse_args(argv)
    if args.poll_seconds <= 0:
        parser.error("--poll-seconds must be greater than zero")

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        if args.once:
            published = run_once(
                args.baseline_jsonl, args.denied_jsonl, args.output_dir
            )
            LOGGER.info("published model version %s", published.name)
        else:
            LOGGER.info(
                "watching baseline %s and explicit denials %s",
                args.baseline_jsonl,
                args.denied_jsonl,
            )
            run_daemon(
                args.baseline_jsonl,
                args.denied_jsonl,
                args.output_dir,
                args.poll_seconds,
            )
    except (OSError, ValueError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
