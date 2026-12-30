#!/usr/bin/env python3

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path


SKIP_DIRECTORIES = {".git", ".venv", "__pycache__", "node_modules"}
COMPONENTS = (
    "envoy_proxy",
    "healing_daemon",
    "proxy_wasm_filter",
    "ebpf_lsm_program",
    "onnx_drift_model",
)


def _sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _process_executable(keywords, fallback_paths):
    proc = Path("/proc")
    if proc.is_dir():
        for process in sorted(proc.iterdir(), key=lambda entry: entry.name):
            if not process.name.isdigit():
                continue
            try:
                arguments = (process / "cmdline").read_bytes().split(b"\0")
                executable = os.readlink(process / "exe")
            except OSError:
                continue

            executable = executable.removesuffix(" (deleted)")
            executable_path = Path(executable)
            executable_name = executable_path.name.lower()
            argv_zero = (
                Path(arguments[0].decode(errors="replace")).name.lower()
                if arguments and arguments[0]
                else ""
            )
            if any(
                keyword in executable_name or keyword in argv_zero
                for keyword in keywords
            ) or (
                "revivor-agent" in executable_name
                or "revivor-agent" in argv_zero
            ):
                candidate = executable_path.resolve()
                if candidate.is_file():
                    return candidate

    for fallback in fallback_paths:
        if fallback.is_file():
            return fallback.resolve()
    return None


def _project_artifacts(project_dir):
    matches = {component: [] for component in COMPONENTS[2:]}
    for current, directories, filenames in os.walk(project_dir):
        directories[:] = sorted(
            directory
            for directory in directories
            if directory not in SKIP_DIRECTORIES
        )
        for filename in filenames:
            lowered = filename.lower()
            component = None
            if lowered.endswith(".wasm"):
                component = "proxy_wasm_filter"
            elif lowered.endswith((".bpf.o", ".ebpf.o")):
                component = "ebpf_lsm_program"
            elif lowered.endswith(".onnx"):
                component = "onnx_drift_model"
            if component:
                matches[component].append(Path(current) / filename)

    discovered = {}
    for component, paths in matches.items():
        paths.sort(
            key=lambda path: (
                "release" not in path.parts,
                str(path).lower(),
            )
        )
        discovered[component] = paths[0].resolve() if paths else None
    return discovered


def _entry(path):
    if path is None or not path.is_file():
        return {
            "path": "NOT_FOUND",
            "expected_sha256": None,
            "required": True,
        }
    return {
        "path": str(path.resolve()),
        "expected_sha256": _sha256(path),
        "required": True,
    }


def generate_manifest(project_dir, output):
    project_dir = Path(project_dir).resolve()
    if not project_dir.is_dir():
        raise ValueError(f"Project directory does not exist: {project_dir}")

    discovered = _project_artifacts(project_dir)
    discovered["envoy_proxy"] = _process_executable(
        ("envoy",),
        (Path("/usr/local/bin/envoy"),),
    )
    healing_fallbacks = (
        project_dir / "target" / "release",
        project_dir / "rust-agent" / "target" / "release",
    )
    healing_binary = _process_executable(
        ("healing", "revivor-daemon", "moka"),
        tuple(
            path
            for release_dir in healing_fallbacks
            if release_dir.is_dir()
            for path in sorted(release_dir.iterdir())
            if path.is_file() and os.access(path, os.X_OK)
        ),
    )
    discovered["healing_daemon"] = healing_binary

    artifacts = {
        component: _entry(discovered.get(component))
        for component in COMPONENTS
    }
    manifest = {
        "schema_version": "1.0",
        "generated_utc": datetime.now(timezone.utc).isoformat().replace(
            "+00:00", "Z"
        ),
        "host": os.uname().nodename,
        "artifacts": artifacts,
    }

    output_path = Path(output)
    if not output_path.is_absolute():
        output_path = project_dir / output_path
    output_path = output_path.resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(manifest, indent=2) + "\n",
        encoding="utf-8",
    )

    for component, artifact in artifacts.items():
        if artifact["path"] == "NOT_FOUND":
            print(f"[WARN] {component}: artifact not found")
        else:
            print(
                f"[OK] {component}: {artifact['path']} "
                f"(sha256 {artifact['expected_sha256']})"
            )
    print(f"Manifest written to {output_path}")
    return manifest


def build_manifest(project_dir=".", output="integrity_manifest.json"):
    return generate_manifest(project_dir, output)


def main():
    parser = argparse.ArgumentParser(
        description="Discover Revivor runtime artifacts and write SHA-256 manifest."
    )
    parser.add_argument(
        "--project-dir",
        default=".",
        help="Root path of the Revivor repository (default: current directory).",
    )
    parser.add_argument(
        "--output",
        default="integrity_manifest.json",
        help="Manifest output path (default: integrity_manifest.json in project-dir).",
    )
    arguments = parser.parse_args()
    generate_manifest(arguments.project_dir, arguments.output)


if __name__ == "__main__":
    main()
