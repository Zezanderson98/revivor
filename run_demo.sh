#!/usr/bin/env bash
set -euo pipefail

quarantine_pid=''
dashboard_pid=''
agent_pid=''
envoy_pid=''
cleanup_started=0

cleanup() {
  if (( cleanup_started )); then
    return
  fi
  cleanup_started=1
  trap - EXIT INT TERM HUP

  local pid
  local -a pids=()
  for pid in "${envoy_pid}" "${agent_pid}" "${dashboard_pid}" "${quarantine_pid}"; do
    [[ -n "$pid" ]] && pids+=("$pid")
  done

  for pid in "${pids[@]}"; do
    if [[ "$pid" == "$agent_pid" ]]; then
      sudo -n kill "$pid" 2>/dev/null || true
    else
      kill "$pid" 2>/dev/null || true
    fi
  done

  for pid in "${pids[@]}"; do
    for _ in {1..20}; do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
      printf 'Demo service %s did not stop gracefully; forcing shutdown.\n' "$pid" >&2
      if [[ "$pid" == "$agent_pid" ]]; then
        sudo -n kill -KILL "$pid" 2>/dev/null || true
      else
        kill -KILL "$pid" 2>/dev/null || true
      fi
    fi
    wait "$pid" 2>/dev/null || true
  done
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-$ROOT_DIR/.venv/bin/python}"
AGENT_BINARY="${REVIVOR_AGENT_BINARY:-$ROOT_DIR/rust-agent/target/release/revivor-agent}"
ENVOY_BINARY="${ENVOY_BINARY:-$(command -v envoy || true)}"
WASM_MODULE="$ROOT_DIR/envoy-wasm/target/wasm32-unknown-unknown/release/revivor_envoy_wasm.wasm"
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

if [[ ! -x "$AGENT_BINARY" ]]; then
  printf 'Rust agent binary not found: %s\n' "$AGENT_BINARY" >&2
  printf 'Build it with: cargo build --manifest-path rust-agent/Cargo.toml --release\n' >&2
  exit 1
fi
if [[ -z "$ENVOY_BINARY" || ! -x "$ENVOY_BINARY" ]]; then
  printf 'Envoy binary not found. Install Envoy or set ENVOY_BINARY.\n' >&2
  exit 1
fi
if [[ ! -f "$WASM_MODULE" ]]; then
  printf 'Proxy-Wasm module not found: %s\n' "$WASM_MODULE" >&2
  printf 'Build it with the Phase 3 command in README.md.\n' >&2
  exit 1
fi

port_in_use() {
  "$PYTHON" -c 'import socket,sys; s=socket.socket(); s.settimeout(.2); result=s.connect_ex(("127.0.0.1", int(sys.argv[1]))); s.close(); raise SystemExit(0 if result == 0 else 1)' "$1" >/dev/null 2>&1
}

for port in 3001 8000 8181 9901 10000; do
  if port_in_use "$port"; then
    printf 'Port %s is already in use; stop its service before starting the demo.\n' "$port" >&2
    exit 1
  fi
done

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
sudo -v
"$ENVOY_BINARY" --mode validate -c envoy-wasm/envoy.yaml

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

sudo -E "$AGENT_BINARY" &
agent_pid=$!
wait_for_url "http://127.0.0.1:8181/health" "$agent_pid"

"$PYTHON" -m uvicorn app:app --app-dir test-kit --host 127.0.0.1 --port 8000 &
dashboard_pid=$!
wait_for_url "http://127.0.0.1:8000/dashboard" "$dashboard_pid"

"$PYTHON" test-kit/quarantine_server.py &
quarantine_pid=$!
wait_for_url "http://127.0.0.1:3001/api/captures" "$quarantine_pid"

"$ENVOY_BINARY" -c envoy-wasm/envoy.yaml &
envoy_pid=$!
wait_for_url "http://127.0.0.1:10000/" "$envoy_pid"

printf '\nRevivor local demo is running.\n'
printf 'Dashboard: http://127.0.0.1:10000/dashboard\n'
printf 'Unprotected baseline: http://127.0.0.1:8000/\n'
printf 'Revivor protected via Envoy: http://127.0.0.1:10000/\n'
printf 'Rust agent: http://127.0.0.1:8181/health\n'
printf 'ONNX model: %s/ml-pipeline/models/active_model.onnx\n' "$ROOT_DIR"
printf 'Press Ctrl-C to stop the local services.\n'
wait "$dashboard_pid"
