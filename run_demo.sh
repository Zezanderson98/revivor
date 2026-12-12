#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-$ROOT_DIR/.venv/bin/python}"
cd "$ROOT_DIR"

if [[ ! -x "$PYTHON" ]]; then
  printf 'Python environment not found: %s\n' "$PYTHON" >&2
  printf 'Create it and install dependencies with:\n' >&2
  printf '  python3 -m venv .venv\n' >&2
  printf '  .venv/bin/pip install -r test-kit/requirements.txt -r ml-pipeline/requirements.txt\n' >&2
  exit 1
fi

if ! "$PYTHON" -c 'import fastapi, httpx, numpy, onnx, uvicorn' >/dev/null 2>&1; then
  printf 'Demo dependencies are missing. Install them with:\n' >&2
  printf '  .venv/bin/pip install -r test-kit/requirements.txt -r ml-pipeline/requirements.txt\n' >&2
  exit 1
fi

ensure_kernel_filesystems() {
  if ! mountpoint -q /sys/kernel/tracing; then
    sudo mount -t tracefs tracefs /sys/kernel/tracing
  fi
  if ! mountpoint -q /sys/kernel/security; then
    sudo mount -t securityfs securityfs /sys/kernel/security
  fi

  if [[ ! -d /sys/kernel/tracing/events/syscalls ]]; then
    printf 'Syscall tracepoints are unavailable under /sys/kernel/tracing/events/syscalls\n' >&2
    return 1
  fi
}

ensure_kernel_filesystems
"$PYTHON" ml-pipeline/train_model.py

target_pid=''
dashboard_pid=''
cleanup() {
  if [[ -n "$dashboard_pid" ]]; then
    kill "$dashboard_pid" 2>/dev/null || true
    wait "$dashboard_pid" 2>/dev/null || true
  fi
  if [[ -n "$target_pid" ]]; then
    kill "$target_pid" 2>/dev/null || true
    wait "$target_pid" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

"$PYTHON" -m http.server 3000 --bind 127.0.0.1 --directory test-kit &
target_pid=$!
"$PYTHON" -m uvicorn app:app --app-dir test-kit --host 127.0.0.1 --port 8000 &
dashboard_pid=$!

wait_for_url() {
  local url="$1"
  local process_id="$2"
  for _ in {1..50}; do
    if ! kill -0 "$process_id" 2>/dev/null; then
      printf 'Demo service exited before becoming ready: %s\n' "$url" >&2
      return 1
    fi
    if curl --fail --silent "$url" >/dev/null; then
      return 0
    fi
    sleep 0.2
  done
  printf 'Demo service did not become ready: %s\n' "$url" >&2
  return 1
}

wait_for_url "http://127.0.0.1:3000/" "$target_pid"
wait_for_url "http://127.0.0.1:8000/dashboard" "$dashboard_pid"

printf '\nRevivor local demo is running.\n'
printf 'Dashboard: http://127.0.0.1:8000/dashboard\n'
printf 'Example target: http://127.0.0.1:3000/\n'
printf 'ONNX model: %s/ml-pipeline/models/active_model.onnx\n' "$ROOT_DIR"
printf 'Press Ctrl-C to stop the local services.\n'
wait "$dashboard_pid"
