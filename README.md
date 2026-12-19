<p align="center">
  <img width="100%" src="assets/revivor-banner.svg" alt="Revivor Runtime Self-Healing and Continuous Security Audit Framework">
</p>

<p align="center">
  <img width="100%" src="assets/revivor-stack-badges.svg" alt="Revivor technology stack: Envoy Proxy, Proxy-Wasm, Rust Healing Agent, Moka Cache, eBPF, BPF LSM, ONNX Runtime, Tokio, Axum, Python, FastAPI, and libbpf-rs">
</p>

Revivor is an open-source Apache-2.0 project for preserving active user sessions and auditing AI agents and software drift. It is designed for startups, nonprofits, clinics, tenants' unions, and other organizations that need practical security visibility without an expensive security consultant.


## Why Revivor?
Small organizations, clinics, tenants' unions, and growing startups face two major bottlenecks:
1. **The Speed vs. Survival Trap:** Heavy runtime security (traditional RASP are intrusive requiring application code changes while adding noticeable latency. Meanwhile, WAFs inspect and block malicious traffic at the perimeter edge, leaving them completely blind to internal exploits once an attacker slips inside.) While lightweight setups leave apps exposed to exploits that crash processes and drop active user sessions.
2. **The Security & Audit Gap:** Enterprise pen-tests and compliance reports cost more than a small team's budget, and organizations have no cheap way to verify whether third-party software, vendor updates, or AI inbox agents have silently changed behavior.

**Revivor** solves both with **zero changes to your application's source code**:
- **Live Thread Healing (`ebpf-sensor/` & `rust-agent/`):** Linux eBPF LSM hooks catch internal exploits in the kernel and alert a memory-safe Rust Healing Agent via zero-copy Ring Buffers to isolate corrupted operations without killing the parent process or dropping active users.
- **Closed-Loop Edge Shield (`envoy-wasm/`):** Envoy Proxy + WebAssembly (Wasm) filters apply live blocking/rerouting rules pushed by the Rust agent with zero restarts.
- **Silent-Change & Drift Watchdog (`ml-pipeline/`):** Local ONNX Runtime models baseline normal syscall and API traffic patterns, catching silent vendor updates, unauthorized outbound connections, or model drift daily at near-zero cost.
- **Afternoon Test Kit & Live Audit Reports (`test-kit/`):** A one-command chaos & audit suite any small organization can run in an afternoon to stress-test its own apps or AI agents and generate human-readable compliance evidence instead of expensive consultant PDFs.




## Architecture

1. **Edge capture (`envoy-wasm/`)** - Envoy wraps a local application with a hot-swappable `proxy-wasm` filter.
2. **Local ML watchdog (`ml-pipeline/`)** - An offline ONNX model detects behavioral anomalies and silent changes.
3. **Kernel detection (`ebpf-sensor/`)** - LSM and tracepoint sensors report suspicious syscalls to a Rust agent.
4. **Session preservation (`rust-agent/`)** - A Rust daemon isolates broken threads, preserves sessions, and pushes live rules.
5. **Afternoon Audit (`test-kit/`)** - A plain-English local dashboard and compliance report.

![Revivor closed-loop architecture diagram](assets/architecture.svg)

## Live Audit Dashboard Preview

![Revivor Live Audit Dashboard](assets/dashboard-audit.png)













# Revivor Afternoon Security & Drift Audit

- **Timestamp:** 2026-12-19 21:56 UTC
- **Target:** http://127.0.0.1:10000
- **Audit scope:** Local HTTP behavior checks

## Plain-English Results

| Result | Value |
|---|---:|
| Active User Session Survival Rate | 100.0% |
| Response Latency | 23.6 ms |
| Exploits Blocked | 1 observed protection actions |
| Silent Vendor/Agent Drift Detected | Not detected |

## Revivor Live Stack Status

| Component | Status |
|---|---|
| eBPF Kernel Sensor | Active |
| ONNX AI Watchdog | Active (sha256:5a448e83e9c6fc23871fce43fad1539b54da57cd0ed298e9ae868a6c37dc1d46) |
| Rust moka Session Cache | Online (Rust agent reachable) |
| Envoy Proxy-Wasm Active Rules | Active; 1 configured: auto-ebpf-ai-quarantine |
| Agent event feed | 444 recent event(s) observed |

Protection actions during this audit: Envoy HTTP 403 = 0; quarantine reroutes = 1; new eBPF LSM denials = 0. Other probe refusals (not attributed to Revivor) = 0.

## What This Means

- `12/12` session-preservation probes completed successfully.
- The target returned an HTTP 200 response during its initial reachability check.
- Drift result: No repeated response change observed..

## Scope and Limitations

This audit queried the live Revivor eBPF, Rust agent, ONNX, and Envoy endpoints. Protection counts include observed Envoy 403 responses, marked quarantine reroutes, and new eBPF LSM denials during this audit. The audit still checks reachability, repeated-session behavior, response timing, suspicious-input responses, and repeated response fingerprints. It does not replace a full application assessment or production intrusion prevention system.

Generated locally by Revivor.


## Firmware & Vendor Update Integrity Check

- Result: VERIFIED — Authentic Vendor File (0 Bytes Altered)
- File: 3150A11.exe
- File size: 4057184 bytes
- Computed SHA-256: `f7b8650f028b27dcdf840bbc27a10342ccce6db4d5a892982fa2d7d4f881256b`
- Expected SHA-256: `f7b8650f028b27dcdf840bbc27a10342ccce6db4d5a892982fa2d7d4f881256b`
- Checked (UTC): 2026-12-19T21:56:17.295Z
- Processing: local browser only; file not uploaded



[revivor_audit_report(19).md](https://github.com/user-attachments/files/36599215/revivor_audit_report.19.md)

## Compliance & Regulatory Alignment: Auditor-Ready Technical Evidence

Small organizations, clinics, and startups rarely have the budget for annual \$15,000+ security assessments, yet regulators, grantmakers, and enterprise partners still require documented proof of technical safeguards. **Revivor’s Afternoon Audit Dashboard** turns live runtime tests and local integrity checks into timestamped **Markdown** (for Git version control) and **printable HTML/PDF** reports aligned with local and global standards:

| Revivor Control / Report Artifact | Nigeria (NDPA 2023 & NDPC) | Global Standards (ISO 27001, GDPR, SOC 2, HIPAA) | Verifiable Evidence Generated |
| :--- | :--- | :--- | :--- |
| **Session Survival & Latency Benchmarks (`:8000` vs `:10000`)** | **NDPA Sec. 39(1)(c)–(d):** Ongoing system availability, resilience, and prompt restoration of access | **ISO 27001 (A.8.14)** Infrastructure resilience; **GDPR (Art. 32(1)(b))** Ongoing system availability; **SOC 2 (A1.2)** Service availability; **HIPAA (§ 164.308(a)(7))** Contingency & uptime controls | Side-by-side latency metrics and Active User Session Survival Rates under simulated exploit stress |
| **Afternoon Chaos & Drift Audit Runs** | **NDPA Sec. 39(1)(e)–(f):** Regular testing, assessment, and evaluation of technical safeguards | **ISO 27001 (A.8.8)** Technical vulnerability management; **GDPR (Art. 32(1)(d))** Regular security control testing; **SOC 2 (CC4.1 / CC4.2)** Ongoing control evaluations; **HIPAA (§ 164.308(a)(1))** Risk & activity reviews | Timestamped, human-readable audit trails supporting NDPC Compliance Audit Returns (CARs) |
| **eBPF LSM Containment (`-EPERM`) & Envoy Wasm Quarantine** | **NDPA Sec. 24(1)(f) & Sec. 39(1):** Technical measures blocking unauthorized access or execution | **ISO 27001 (A.8.20)** Network & boundary defense; **SOC 2 (CC6.1 / CC6.6)** Logical access & perimeter protection; **HIPAA (§ 164.312(a)(1) & (e)(1))** Technical access & transmission security | Proof of active kernel syscall enforcement and zero-restart edge quarantine rules |
| **Local ONNX Drift Watchdog (`/api/events`)** | **NDPA Sec. 39(1)(g):** Continuous monitoring against evolving operational and behavioral risks | **ISO 27001 (A.8.16)** Anomalous behavior monitoring; **SOC 2 (CC7.2)** Real-time system anomaly detection; **HIPAA (§ 164.312(b))** System activity audit logging | Offline anomaly scores and syscall/network telemetry logs with zero external cloud exposure |
| **Browser Web Crypto SHA-256 Integrity Checker** | **NDPA Sec. 24(2) & Part VIII:** Data/software integrity and strict local data residency | **ISO 27001 (A.8.32)** Controlled change management; **SOC 2 (CC8.1 / PI1.1)** Change & processing integrity; **HIPAA (§ 164.312(c))** Protection against improper alteration | Local cryptographic hash verification of vendor updates/firmware embedded directly in audit reports |

> **Compliance Scope Note:** Revivor provides verifiable technical safeguards and documentary audit evidence. Organizations pair these exported reports with internal privacy governance and, for statutory filings in Nigeria, a licensed Data Protection Compliance Organisation (DPCO) to fulfill full regulatory compliance.













## Clone & Quickstart Overview

Clone the repository and enter it from any Linux, WSL2, or other Linux shell:

```bash
git clone https://github.com/Zezanderson98/revivor.git && cd revivor
```

The repository has four setup phases:

1. **Phase 1 — Afternoon Audit Dashboard & Drift Test Kit:** create the Python environment and start the local audit dashboard and test kit.
2. **Phase 2 — eBPF Kernel Sensor and Rust Healing Agent:** generate the kernel-matched BTF header, build the sensor and Rust daemon, and attach them with kernel privileges.
3. **Phase 3 — Envoy Proxy-Wasm Edge Filter:** build the Wasm filter and install the pinned Envoy binary.
4. **Phase 4 — Local ONNX Anomaly/Drift Pipeline:** train or promote a model, run ML validation, and verify zero-downtime reload behavior.

After completing the Phase 1-3 build prerequisites, run the integrated local stack from the repository root:

```bash
./run_demo.sh
```

The runner starts the Rust agent, FastAPI dashboard, loopback quarantine listener, and Envoy, checks ports and mount state, waits for each service, and stops the processes it started when interrupted.

## Phase 1: Afternoon Audit Dashboard & Drift Test Kit

The Phase 1 test kit is dependency-light and runs entirely on the local machine. It checks a loopback or private-network target, measures response latency, performs concurrent session-preservation probes, fingerprints response behavior, and exports reports as both Markdown and a styled, printable HTML report that can be saved as PDF.

### Prerequisites

- Python 3.10+
- `python3-venv`
- `pip`
- Ubuntu, WSL2, or another Linux environment
- For Phase 1 only: a local HTTP target
- For the integrated stack: the Rust agent and Envoy/Wasm prerequisites from Phases 2 and 3

### Run the integrated local stack

After building the eBPF sensor, Rust agent, and Proxy-Wasm module using the Phase 2 and Phase 3 instructions below, start all local services from the repository root:

```bash
./run_demo.sh
```

The runner starts the Rust agent, FastAPI dashboard, loopback quarantine listener, and Envoy. It checks ports before startup, validates the Envoy configuration, waits for service readiness, and stops the processes it started when interrupted. Open `http://127.0.0.1:8000/dashboard`.

The default audit target is the Revivor-protected Envoy listener at `http://127.0.0.1:10000`. Use **Unprotected baseline (:8000)** to compare direct traffic with the same FastAPI service without Envoy. The live stack banner polls the Rust agent, ONNX model, session-cache endpoint, active Envoy rules, and proxy listener; unavailable components are shown as unavailable rather than treated as protected.

### Start the dashboard

```bash
python3 -m venv .venv
.venv/bin/pip install -r test-kit/requirements.txt
.venv/bin/uvicorn app:app --app-dir test-kit --host 127.0.0.1 --port 8000 --reload
```

For standalone Phase 1 use, open:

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

Then select the direct target in the dashboard, or enter `http://127.0.0.1:3000` manually.

The dashboard also includes a browser-based Firmware & Vendor Update Integrity Checker. It hashes selected files locally with Web Crypto, compares them with an optional vendor SHA-256 checksum, and adds the latest result to downloaded audit reports without uploading the file.








## Phase 2: eBPF Kernel Sensor and Rust Healing Agent

Phase 2 provides a libbpf-rs Rust daemon, an eBPF Ring Buffer event map, LSM hooks,
and a tracepoint hook. It also preserves short-lived sessions in an in-memory `moka`
cache and exposes local health, event, and session APIs.

### Prerequisites

- Linux kernel 5.7+ with BTF enabled and exposed at `/sys/kernel/btf/vmlinux`
- BPF LSM enabled in the running kernel
- `root`/`sudo` or `CAP_BPF` + `CAP_SYS_ADMIN` privileges
- Rust toolchain (`rustup` and `cargo`)
- `bpftool`
- `make`
- System packages: `clang`, `llvm`, `libelf-dev`, `zlib1g-dev`, `libcap-dev`,
  `libpcap-dev`, and `pahole`

### Build prerequisites

```bash
sudo apt-get update
sudo apt-get install -y clang llvm libelf-dev zlib1g-dev libcap-dev libpcap-dev pahole
```

Generate the kernel BTF header for the running Linux or WSL2 kernel:

```bash
# Install a kernel-matched bpftool package for your distribution if this command is unavailable.
bpftool btf dump file /sys/kernel/btf/vmlinux format c > ebpf-sensor/vmlinux.h
```

The agent automatically ensures tracefs and securityfs are mounted before
attaching its eBPF programs. For the WSL2 startup and live-verification details,
see the final section of this README.

Build and run:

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
`/health` reports `"ebpf_loaded":true`. LSM and Ring Buffer attachment still
require kernel support and sufficient privileges. A missing `vmlinux.h` is a
build error rather than a silently inactive sensor. The sensor does not send
process-wide `SIGKILL`; configured denials return `-EPERM` from the relevant
LSM hook.

## Phase 3: Envoy Proxy-Wasm Edge Filter

Envoy listens on `127.0.0.1:10000` and forwards to the primary local service at
`127.0.0.1:8000` (the Phase 1 FastAPI audit service). The Rust `proxy-wasm` filter polls the agent's loopback-only
`/api/envoy/rules` endpoint once per second and shares validated rule snapshots
across requests. Rules can block matching path prefixes with HTTP 403 or
reroute requests to the configured primary or quarantine cluster. A Lua filter
clears the route cache only when Wasm marks a trusted reroute, so Envoy
re-evaluates the updated authority. The Wasm filter removes any client-supplied
marker before evaluating policy.

### Prerequisites

- Rust toolchain with the `wasm32-unknown-unknown` target
- `curl`
- `sha256sum`
- Envoy v1.40.2

On Ubuntu x86_64, install the official Envoy release binary. This pins v1.40.2
and verifies the SHA-256 digest published by its GitHub release:

```bash
curl -fL -o /tmp/envoy-1.40.2-linux-x86_64 \
  https://github.com/envoyproxy/envoy/releases/download/v1.40.2/envoy-1.40.2-linux-x86_64
echo '1d64506e25c1844f146162ddb2ece7010fa4e784faddb40a079021491f1f03cc  /tmp/envoy-1.40.2-linux-x86_64' \
  | sha256sum --check
sudo install -m 0755 /tmp/envoy-1.40.2-linux-x86_64 /usr/local/bin/envoy
envoy --version
```

Build the Wasm module for Envoy's V8 runtime and validate the configuration.
The `wasi_call_ctors` cfg is required by the Proxy-Wasm SDK so Envoy registers
the filter's root context:

```bash
rustup target add wasm32-unknown-unknown
RUSTFLAGS='--cfg wasi_call_ctors' cargo build \
  --manifest-path envoy-wasm/Cargo.toml \
  --target wasm32-unknown-unknown --release
envoy --mode validate -c envoy-wasm/envoy.yaml
envoy -c envoy-wasm/envoy.yaml
```

The configured clusters are primary `127.0.0.1:8000`, quarantine
`127.0.0.1:3001`, and the Rust agent `127.0.0.1:8181`. The loopback quarantine
responder adds `x-revivor-quarantine: true` so audits can distinguish a real
quarantine reroute from a normal upstream response. `run_demo.sh` starts the
upstreams before Envoy. The listener and admin interface are
loopback-only. Do not expose the unauthenticated rules API to untrusted
networks.

Inspect or update live rules through the agent:

```bash
curl http://127.0.0.1:8181/api/envoy/rules
curl -X PUT http://127.0.0.1:8181/api/envoy/rules \
  -H 'content-type: application/json' \
  -d '{"rules":[{"id":"block-admin","path_prefix":"/admin","action":"block"},{"id":"quarantine-ai","path_prefix":"/ai","action":"reroute","target":"quarantine"}]}'
curl -i http://127.0.0.1:10000/admin
```

The final request should return HTTP 403. The filter keeps its last valid
snapshot if a poll fails; traffic is unchanged until the first valid snapshot
arrives. An explicit LSM `-EPERM` denial or sustained model anomaly can install
the deduplicated `auto-ebpf-ai-quarantine` rule at the front of the live
ruleset. It reroutes `/ai` requests to quarantine. Manual updates preserve
sensor-generated rules, and `auto-ebpf-` rule IDs are reserved for the sensor.

## Phase 4: Local ONNX Anomaly/Drift Pipeline

The Rust agent runs local ONNX inference on eBPF Ring Buffer events. Its input
features are event-window `exec_count`, `outbound_connections`,
`unique_processes`, `denied_events`, and `events_per_minute`. Event scores and
model versions appear in `/api/events`. Explicit LSM denials trigger the
quarantine rule immediately. Observed events trigger it when the ONNX model
reports an anomaly after at least eight events in the 60-second feature
window. The auto rule targets `/ai`, not unrelated application paths.

### Prerequisites

- Python 3.10+ with dependencies from `ml-pipeline/requirements.txt` in `.venv`
- The Rust agent built from Phase 2

### Train and promote a local model

Without a supplied baseline, the trainer uses a deterministic synthetic
baseline. For deployments, provide reviewed newline-delimited JSON feature
rows containing exactly the five names above. Promotion validates the ONNX
model and atomically renames it into place:

```bash
python3 -m venv .venv
.venv/bin/pip install -r ml-pipeline/requirements.txt
python3 ml-pipeline/train_model.py
```

The default model path is `ml-pipeline/models/active_model.onnx`. Use
`--baseline-jsonl PATH` for reviewed rows and `--output PATH` to select another
destination. Optional denial samples in
`ml-pipeline/data/captured_denials.jsonl` calibrate the threshold. The agent
appends explicit denial features to this local file, capped at 8 MiB and
ignored by Git.

The retraining daemon watches the reviewed baseline and denial-sample files,
queues training in a background worker when either changes, validates each
model, stores a versioned copy, and atomically replaces `active_model.onnx`.
It requires at least 32 baseline rows:

```bash
python3 ml-pipeline/retrain_daemon.py \
  --baseline-jsonl ml-pipeline/data/approved_baseline.jsonl \
  --denied-jsonl ml-pipeline/data/captured_denials.jsonl
```

Add `--once` for a single promotion. Review captured samples before using them
to influence a production policy.

### Zero-downtime model reload

The agent watches the active model every two seconds and computes its SHA-256
version. It loads and validates replacement sessions off the request path,
then atomically swaps the shared model pointer. Existing inferences can finish
on the previous session; a failed replacement leaves that model active. The
default path is `ml-pipeline/models/active_model.onnx`. Set
`REVIVOR_MODEL_PATH` or `REVIVOR_DENIED_SAMPLES_PATH` to override the model or
denial-sample paths.

Check model status or request an immediate reload:

```bash
curl http://127.0.0.1:8181/health
curl -X POST http://127.0.0.1:8181/api/ml/reload
```

`/health` reports `onnx_loaded` and the active `model_version` SHA-256 digest.
Model updates are detected automatically; no agent restart is required, and
active user sessions remain available.

Run the ML tests and builds from the repository root:

```bash
python3 -m unittest discover -s ml-pipeline -p 'test_*.py' -v
cargo test --manifest-path rust-agent/Cargo.toml
cargo build --manifest-path rust-agent/Cargo.toml --release
RUSTFLAGS='--cfg wasi_call_ctors' cargo build \
  --manifest-path envoy-wasm/Cargo.toml \
  --target wasm32-unknown-unknown --release
envoy --mode validate -c envoy-wasm/envoy.yaml
```

## Verification & Kernel Mount Hardening (Linux / WSL2)

Before attaching eBPF programs, the Rust agent checks that tracefs and
securityfs are mounted. If either is missing, it attempts to mount it
automatically. `run_demo.sh` performs the same checks with `sudo`. The agent
must run as root or have `CAP_SYS_ADMIN`; it reports an explicit startup error
if it cannot mount the filesystems or if syscall tracepoints are unavailable.
This avoids requiring a manual tracefs mount after a WSL2 reboot.

The equivalent manual checks are:

```bash
mountpoint -q /sys/kernel/tracing || sudo mount -t tracefs tracefs /sys/kernel/tracing
mountpoint -q /sys/kernel/security || sudo mount -t securityfs securityfs /sys/kernel/security
test -r /sys/kernel/tracing/events/syscalls/sys_enter_execve/id
```

Live WSL2 verification confirmed `/health` reports both `"ebpf_loaded":true`
and `"onnx_loaded":true`, and `/api/events` contains ONNX scores for kernel
telemetry. Envoy's agent-cluster request counter confirmed live rule polling;
the Wasm filter routed the automatically generated
`auto-ebpf-ai-quarantine` rule to the quarantine upstream without runtime
errors.
