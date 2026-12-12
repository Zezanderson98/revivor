# Revivor🛡️⚡

Revivor is an open-source Apache-2.0 project for preserving active user sessions and auditing AI agents and software drift. It is designed for startups, nonprofits, clinics, tenants' unions, and other organizations that need practical security visibility without an expensive security consultant.

## Why Revivor?

Small organizations often have to choose between heavyweight runtime security
that adds operational overhead and lightweight setups that provide limited
visibility. They may also lack an affordable way to verify whether third-party
software, vendor updates, or AI agents have silently changed behavior.

Revivor aims to address these gaps without requiring changes to an application's
source code:

- **Live thread healing (`ebpf-sensor/` and `rust-agent/`):** Linux eBPF sensors
  report suspicious kernel activity to a memory-safe Rust agent, which can
  isolate operations while preserving the parent process and active sessions.
- **Closed-loop edge protection (`envoy-wasm/`):** Envoy and WebAssembly filters
  apply live blocking or rerouting rules from the Rust agent without restarting
  the proxy.
- **Silent-change and drift monitoring (`ml-pipeline/`):** Local ONNX Runtime
  models can baseline syscall and API behavior to help identify anomalies,
  unexpected outbound connections, or changes in behavior.
- **Local audit test kit (`test-kit/`):** A one-command test suite checks an
  application's behavior and produces human-readable audit reports.

## Architecture

1. **Edge capture (`envoy-wasm/`)** - Envoy wraps a local application with a hot-swappable `proxy-wasm` filter.
2. **Local ML watchdog (`ml-pipeline/`)** - An offline ONNX model detects behavioral anomalies and silent changes.
3. **Kernel detection (`ebpf-sensor/`)** - LSM and tracepoint sensors report suspicious syscalls to a Rust agent.
4. **Session preservation (`rust-agent/`)** - A Rust daemon isolates broken threads, preserves sessions, and pushes live rules.
5. **Afternoon Audit (`test-kit/`)** - A plain-English local dashboard and compliance report.

## Phase 1: Afternoon Audit Dashboard & Drift Test Kit

The Phase 1 test kit is dependency-light and runs entirely on the local machine. It checks a loopback or private-network target, measures response latency, performs concurrent session-preservation probes, fingerprints response behavior, and generates Markdown and printable HTML reports.

### Requirements

- Python 3.10+
- Ubuntu, WSL2, or another Linux environment
- A target service running locally

### Start the dashboard

The dashboard is served locally at `http://127.0.0.1:8000/dashboard`. Its
default audit target is `http://127.0.0.1:3000`; use the example local target
below or enter another loopback/private-network URL.

```bash
cd /home/andersonzez12/revivor_project
python3 -m venv .venv
.venv/bin/pip install -r test-kit/requirements.txt
.venv/bin/uvicorn app:app --app-dir test-kit --host 127.0.0.1 --port 8000 --reload
```

Open:

```text
http://127.0.0.1:8000/dashboard
```

WSL users can also open `http://127.0.0.1:8000/dashboard` in Windows or run:

```bash
explorer.exe http://127.0.0.1:8000/dashboard
```

### Example local target

```bash
python3 -m http.server 3000 --directory test-kit
```

Then enter `http://127.0.0.1:3000` in the dashboard.

## Phase 2: eBPF Kernel Sensor and Rust Healing Agent

Phase 2 provides a libbpf-rs Rust daemon, an eBPF Ring Buffer event map, LSM hooks,
and a tracepoint hook. It also preserves short-lived sessions in an in-memory `moka`
cache and exposes local health, event, and session APIs.

### Build prerequisites

```bash
sudo apt-get update
sudo apt-get install -y clang llvm libbpf-dev libelf-dev zlib1g-dev build-essential
```

Build and install `bpftool` from its upstream repository, then generate the
header from the running kernel's BTF. The header belongs in `ebpf-sensor/`,
beside `revivor.bpf.c`; the Rust build script reads it from that location.

```bash
git clone --recurse-submodules https://github.com/libbpf/bpftool.git /tmp/bpftool
make -C /tmp/bpftool/src -j"$(nproc)"
sudo install -D -m 0755 /tmp/bpftool/src/bpftool /usr/local/sbin/bpftool

cd /home/andersonzez12/revivor_project
/usr/local/sbin/bpftool btf dump file /sys/kernel/btf/vmlinux format c \
  > ebpf-sensor/vmlinux.h
```

The agent checks for tracefs and securityfs before attaching its eBPF programs.
When either filesystem is not mounted, it attempts to mount it automatically;
the process therefore needs root or `CAP_SYS_ADMIN`. `run_demo.sh` also ensures
both mounts with `sudo` before starting the local demo. The agent exits with an
explicit startup error if it cannot mount the filesystems or if syscall
tracepoints remain unavailable.

```bash
mountpoint -q /sys/kernel/tracing || sudo mount -t tracefs tracefs /sys/kernel/tracing
mountpoint -q /sys/kernel/security || sudo mount -t securityfs securityfs /sys/kernel/security
test -r /sys/kernel/tracing/events/syscalls/sys_enter_execve/id
```

Build the eBPF object and Rust agent, then launch the already-built binary with
the privileges required for kernel attachment:

```bash
make -C ebpf-sensor
cd rust-agent
cargo build --release
sudo -E ./target/release/revivor-agent
```

The daemon listens on `127.0.0.1:8181`. Check:

```bash
curl http://127.0.0.1:8181/health
curl http://127.0.0.1:8181/api/events
```

Successful startup logs an attachment message for each eBPF program and
`/health` reports `"ebpf_loaded":true`. LSM and Ring Buffer attachment require
kernel support and sufficient privileges. The build fails if `vmlinux.h` is
missing rather than silently producing a daemon with an inactive sensor. The
sensor does not send process-wide `SIGKILL`; configured denials return `-EPERM`
from the relevant LSM hook.

On WSL2, the startup checks avoid requiring a manual tracefs mount after reboot.
The sensor and syscall tracepoint were verified live with `/health` reporting
`"ebpf_loaded":true`; the same run reported `"onnx_loaded":true` and produced
event records with ONNX scores. Envoy's agent-cluster request counter confirmed
live polling, and its Wasm filter routed the automatically generated
`auto-ebpf-ai-quarantine` rule to the quarantine upstream with no Wasm runtime
errors.

## Phase 3: Envoy Proxy-Wasm Edge Filter

The Phase 3 Envoy configuration listens on `127.0.0.1:10000` and forwards to
the primary local service at `127.0.0.1:3000`. The Rust `proxy-wasm` filter
polls the agent's loopback-only `/api/envoy/rules` endpoint once per second,
sharing validated rule snapshots across requests. Rules can block matching path
prefixes with HTTP 403 or reroute matching requests to one of the statically
configured primary/quarantine clusters. A small Envoy Lua filter clears the
route cache only when the Wasm filter marks a trusted reroute, so Envoy
re-evaluates the changed authority against those static routes. The Wasm filter
removes any client-supplied marker before evaluating policy. The default empty
ruleset passes traffic through unchanged.

On Ubuntu x86_64, install the official Envoy release binary. The example pins
v1.40.2 and verifies the SHA-256 digest published by the Envoy GitHub release
before installing it:

```bash
curl -fL -o /tmp/envoy-1.40.2-linux-x86_64 \
  https://github.com/envoyproxy/envoy/releases/download/v1.40.2/envoy-1.40.2-linux-x86_64
echo '1d64506e25c1844f146162ddb2ece7010fa4e784faddb40a079021491f1f03cc  /tmp/envoy-1.40.2-linux-x86_64' \
  | sha256sum --check
sudo install -m 0755 /tmp/envoy-1.40.2-linux-x86_64 /usr/local/bin/envoy
envoy --version
```

Build the Wasm module for Envoy's V8 runtime and validate its configuration
before running it. On `wasm32-unknown-unknown`, set the Proxy-Wasm SDK's
initializer cfg so Envoy registers the root context when it loads the module:

```bash
rustup target add wasm32-unknown-unknown
RUSTFLAGS='--cfg wasi_call_ctors' cargo build \
  --manifest-path envoy-wasm/Cargo.toml \
  --target wasm32-unknown-unknown --release
envoy --mode validate -c envoy-wasm/envoy.yaml
envoy -c envoy-wasm/envoy.yaml
```

The configured upstream clusters are primary `127.0.0.1:3000`, quarantine
`127.0.0.1:3001`, and the Rust agent `127.0.0.1:8181`. Start the relevant
upstream services before sending traffic to Envoy at `http://127.0.0.1:10000`.
The Envoy listener, admin interface, and rule-update API are bound to loopback;
do not expose the unauthenticated rule-update endpoint to untrusted networks.

Read and update the live rules with the local Rust agent:

```bash
curl http://127.0.0.1:8181/api/envoy/rules
curl -X PUT http://127.0.0.1:8181/api/envoy/rules \
  -H 'content-type: application/json' \
  -d '{"rules":[{"id":"block-admin","path_prefix":"/admin","action":"block"},{"id":"quarantine-ai","path_prefix":"/ai","action":"reroute","target":"quarantine"}]}'
```

The filter keeps its last valid snapshot if a poll fails. Until the first valid
snapshot arrives, traffic continues without policy changes. Envoy's Wasm filter
is an evolving extension; review Envoy's security and compatibility guidance
before deploying beyond a trusted local environment.

An explicit LSM `-EPERM` denial reported by the eBPF Ring Buffer inserts the
deduplicated rule `auto-ebpf-ai-quarantine` at the front of the live ruleset.
It reroutes only `/ai` requests to the statically configured quarantine
upstream. Manual rule updates preserve sensor-generated rules, and `auto-ebpf-`
IDs are reserved for the sensor. In Phase 4, allowed syscall telemetry can also
trigger that rule if the active model reports an anomaly after the minimum
event-window threshold.

The local agent and Wasm filter can also be exercised with a manual block rule:

```bash
curl -X PUT http://127.0.0.1:8181/api/envoy/rules \
  -H 'content-type: application/json' \
  -d '{"rules":[{"id":"block-admin","path_prefix":"/admin","action":"block"}]}'
curl -i http://127.0.0.1:10000/admin
```

The second command should return HTTP 403. The Envoy listener, admin interface,
and agent rule-update API are loopback-only; do not expose the unauthenticated
rule-update endpoint to untrusted networks.

## Phase 4: Local ONNX Anomaly/Drift Pipeline

The Rust agent performs local ONNX inference on each eBPF Ring Buffer event.
Its five input features are event-window `exec_count`,
`outbound_connections`, `unique_processes`, `denied_events`, and
`events_per_minute`. Scores and model versions are included in `/api/events`.
Explicit LSM `-EPERM` denials immediately install the deduplicated
`auto-ebpf-ai-quarantine` rule. For observed events, an ONNX anomaly installs
the same quarantine rule only after at least eight events have arrived in the
60-second feature window. The rule is visible through `/api/envoy/rules` and
the Wasm filter applies it on its next poll. Automatic rules are intentionally
limited to the `/ai` prefix; they do not block unrelated application paths.

### Train and promote a local model

The training script creates a small, deterministic synthetic baseline when no
reviewed baseline is provided. For real deployments, provide reviewed feature
rows as newline-delimited JSON with exactly the five feature names above.
Model promotion validates the ONNX graph and uses a same-directory atomic
rename:

```bash
python3 -m venv .venv
.venv/bin/pip install -r ml-pipeline/requirements.txt
python3 ml-pipeline/train_model.py
```

By default the model is written to
`ml-pipeline/models/active_model.onnx`. To train from reviewed rows, use
`--baseline-jsonl PATH`; use `--output PATH` to select a different output.
Optional explicit LSM-denial feature rows at
`ml-pipeline/data/captured_denials.jsonl` help calibrate the anomaly threshold.
The agent also appends denial feature rows to this local file; it is capped at
8 MiB and ignored by Git.

The retraining daemon watches the reviewed baseline and denial-sample files,
queues retraining in a background worker when either changes, validates the
result, stores a versioned model, and atomically replaces `active_model.onnx`.
It requires at least 32 reviewed baseline rows. Start it with:

```bash
python3 ml-pipeline/retrain_daemon.py \
  --baseline-jsonl ml-pipeline/data/approved_baseline.jsonl \
  --denied-jsonl ml-pipeline/data/captured_denials.jsonl
```

For a one-time promotion, add `--once`. Keep training inputs local and review
captured samples before relying on them to change a production policy.

### Zero-downtime model reload

The agent watches the active model path every two seconds and computes its
SHA-256 version. A candidate session is loaded and validated off the request
path; only after successful validation does the agent atomically replace the
shared session pointer. Inferences already using the previous session can
finish, and an invalid or partially written replacement leaves the current
model active. The default path is `ml-pipeline/models/active_model.onnx`;
`REVIVOR_MODEL_PATH` and `REVIVOR_DENIED_SAMPLES_PATH` can override the model
and captured-denial paths.

Start the agent as described in Phase 2, then check its model status and
optionally request an immediate reload:

```bash
curl http://127.0.0.1:8181/health
curl -X POST http://127.0.0.1:8181/api/ml/reload
```

`/health` reports `onnx_loaded` and the active `model_version` (a SHA-256
digest). The reload endpoint reports whether it loaded a different model or
found the current version unchanged. Model changes are detected automatically;
the agent does not need to restart, and active user sessions remain available.
The agent, model reload endpoint, and policy-update endpoint are loopback-only.

Run the ML tests and build checks from the repository root:

```bash
python3 -m unittest discover -s ml-pipeline -p 'test_*.py' -v
cargo test --manifest-path rust-agent/Cargo.toml
cargo build --manifest-path rust-agent/Cargo.toml --release
RUSTFLAGS='--cfg wasi_call_ctors' cargo build \
  --manifest-path envoy-wasm/Cargo.toml \
  --target wasm32-unknown-unknown --release
envoy --mode validate -c envoy-wasm/envoy.yaml
```