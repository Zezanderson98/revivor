#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --workspace --release
(
  cd "$ROOT_DIR/envoy-wasm"
  RUSTFLAGS='--cfg wasi_call_ctors' cargo build \
    --manifest-path Cargo.toml \
    --target wasm32-unknown-unknown \
    --release
)
make -C "$ROOT_DIR/ebpf-sensor"

python3 "$ROOT_DIR/generate_manifest.py" \
  --project-dir "$ROOT_DIR" \
  --output "$ROOT_DIR/integrity_manifest.json"

python3 - "$ROOT_DIR/integrity_manifest.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as manifest_file:
    manifest = json.load(manifest_file)
missing = [
    component
    for component, artifact in manifest["artifacts"].items()
    if artifact.get("required") and artifact.get("path") == "NOT_FOUND"
]
if missing:
    print("Release manifest is missing required artifacts: " + ", ".join(missing), file=sys.stderr)
    raise SystemExit(1)
PY
