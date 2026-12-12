# Revivor

Revivor is an open-source Apache-2.0 project for preserving active user sessions and auditing AI agents and software drift. It is designed for startups, nonprofits, clinics, tenants' unions, and other organizations that need practical security visibility without an expensive security consultant.

## Architecture

1. **Edge capture (`envoy-wasm/`)** - Envoy wraps a local application with a hot-swappable `proxy-wasm` filter.
2. **Local ML watchdog (`ml-pipeline/`)** - An offline ONNX model detects behavioral anomalies and silent changes.
3. **Kernel detection (`ebpf-sensor/`)** - LSM and tracepoint sensors report suspicious syscalls to a Rust agent.
4. **Session preservation (`rust-agent/`)** - A Rust daemon isolates broken threads, preserves sessions, and pushes live rules.
5. **Afternoon Audit (`test-kit/`)** - A plain-English local dashboard and compliance report.

## Afternoon Audit & Drift Test Kit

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

## Phase 2: Kernel Sensor and Rust Healing Agent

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

If the syscall tracepoint is missing because tracefs is not mounted, mount it
before starting the agent:

```bash
sudo mount -t tracefs tracefs /sys/kernel/tracing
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
missing rather than silently producing a daemon with an inactive sensor.
The sensor does not send process-wide `SIGKILL`; configured denials return
`-EPERM` from the relevant LSM hook.