<p align="center">
  <img width="100%" src="assets/revivor-banner.svg" alt="Revivor Runtime Self-Healing and Continuous Security Audit Framework">
</p>

<p align="center">
  <img width="100%" src="assets/revivor-stack-badges.svg" alt="Revivor technology stack: Envoy Proxy, Proxy-Wasm, Rust Healing Agent, Moka Cache, eBPF, BPF LSM, ONNX Runtime, Tokio, Axum, Python, FastAPI, and libbpf-rs">
</p>

Revivor is an open-source Apache-2.0 project for preserving active user sessions and auditing AI agents and software drift. It is designed for startups, nonprofits, clinics, tenants' unions, and other organizations that need practical security visibility without an expensive security consultant.

> **Maturity and scope:** Revivor Runtime Security Framework **v0.1.0 (Working Prototype)**. The end-to-end stack has been validated on local loopback/WSL2 infrastructure. Verification covers local prototype components and loopback probes only; it is not a production vulnerability-management service, compliance certification, or guarantee of protection.

## Why Revivor?
Small organizations, clinics, tenants' unions, and growing startups face two major bottlenecks:
1. **The Speed vs. Survival Trap:** Heavy runtime security (traditional RASP are intrusive requiring application code changes while adding noticeable latency. Meanwhile, WAFs inspect and block malicious traffic at the perimeter edge, leaving them completely blind to internal exploits once an attacker slips inside.) While lightweight setups leave apps exposed to exploits that crash processes and drop active user sessions.
2. **The Security & Audit Gap:** Enterprise pen-tests and compliance reports cost more than a small team's budget, and organizations have no cheap way to verify whether third-party software, vendor updates, or AI inbox agents have silently changed behavior.

**Revivor** solves both with **zero changes to your application's source code**:
- **Live Thread Healing (`ebpf-sensor/` & `rust-agent/`):** Linux eBPF LSM hooks catch internal exploits in the kernel and alert a memory-safe Rust Healing Agent via zero-copy Ring Buffers. The platform-neutral sensor interface also supports macOS Endpoint Security and Windows ETW, with WFP blocking available for anomalous outbound IPv4 destinations.
- **Closed-Loop Edge Shield (`envoy-wasm/`):** Envoy Proxy + WebAssembly (Wasm) filters apply live blocking/rerouting rules pushed by the Rust agent with zero restarts.
- **Silent-Change & Drift Watchdog (`ml-pipeline/`):** Local ONNX Runtime models baseline normal syscall and API traffic patterns, catching silent vendor updates, unauthorized outbound connections, or model drift daily at near-zero cost.
- **Chaos Sinkhole & Tarpit (`test-kit/`, `:3001`):** Envoy routes quarantined requests to a local asynchronous sinkhole that delays responses and records canary captures, request metadata, and body fingerprints without blocking the dashboard.
- **Revivor Scan (`revivor-scan/`):** A cross-platform host and project inventory and vulnerability scanner with a local advisory database, signed findings, and optional Windows/Linux leaf uploads to the agent.
- **Afternoon Test Kit & Live Audit Reports (`test-kit/`):** A one-command chaos & audit suite any small organization can run in an afternoon to stress-test its own apps or AI agents and generate human-readable compliance evidence instead of expensive consultant PDFs.




## Architecture

1. **Edge capture (`envoy-wasm/`)** - Envoy wraps a local application with a hot-swappable `proxy-wasm` filter.
2. **Chaos Sinkhole & Tarpit (`test-kit/`, `:3001`)** - Envoy routes quarantined requests to an asynchronous local listener that delays responses and records canary captures.
3. **Local ML watchdog (`ml-pipeline/`)** - An offline ONNX model detects behavioral anomalies and silent changes.
4. **Kernel detection (`ebpf-sensor/`)** - LSM and tracepoint sensors report suspicious syscalls to a Rust agent.
5. **Session preservation (`rust-agent/`)** - A Rust daemon isolates broken threads, preserves sessions, and pushes live rules.
6. **Revivor Scan (`revivor-scan/`)** - A cross-platform inventory and vulnerability scanner with a local advisory database, signed findings, and optional Windows/Linux leaf uploads.
7. **Afternoon Audit (`test-kit/`)** - A plain-English local dashboard and compliance report.

![Revivor closed-loop architecture diagram](assets/architecture.svg)

## Live Audit Dashboard Preview

![Revivor Live Audit Dashboard](assets/dashboard-audit.png)

The integrated dashboard is served at **`http://127.0.0.1:10000/dashboard`**. The v0.1.0 Working Prototype services use loopback HTTP on ports `8000`, `10000`, `8181`, and `3001`; HTTP is not encrypted, and TLS/mTLS is planned for v0.2. It compares the direct FastAPI baseline (`:8000`) with the Envoy-protected listener (`:10000`), measuring response latency and active-session survival under simulated probe pressure. It also provides:

- A one-click, bounded four-wave drill: 50 concurrent legitimate sessions, a capped anomalous `/ai` burst, and a benign kernel telemetry check.
- An Envoy Proxy-Wasm quarantine sinkhole on `:3001` with an async tarpit, unique canary tokens, and SHA-256 request fingerprints.
- A local-only Web Crypto SHA-256 verifier for firmware and software update files; files are never uploaded.
- Four full-stack export actions: **Technical Report (.md)**; a matching **Technical PDF** with the same auditor-grade evidence and print layout; a **Plain-English PDF**; and **Live Dashboard Print**.
- The Plain-English PDF explains NDPA 2023, HIPAA, ISO 27001, and SOC 2 in everyday language, while the paired Technical Report (`.md` or Technical PDF) supplies the formal evidence tables, telemetry, drill results, and IOC log.
- An enterprise SOC dashboard with a loopback HTTP / TLS-mTLS-planned status badge, four-stack health cards, drill scorecard, sinkhole capture table, Web Crypto verifier, and a bottom action bar for technical/plain-English export and dashboard printing.
- A Revivor Scan panel with asynchronous scan progress, signed technical findings, plain-language guidance, local report downloads, and explicitly selected remediation actions.

The report includes informational mapping notes for Nigeria NDPA 2023, ISO 27001, SOC 2, and HIPAA. It is not a compliance certification or legal determination.

## Revivor Scan

The root Cargo workspace contains `rust-agent/` and `revivor-scan/`. The Envoy-Wasm crate remains a separate workspace so its `wasm32-unknown-unknown` build stays independent. Revivor Scan's `revivor-scan` CLI and `revivor-leaf` uploader are cross-platform; Linux `/proc`, dpkg/RPM, socket, SSH, file-permission, and eBPF-related observations are platform-gated. Windows registry inventory reads the 64-bit and WOW6432Node uninstall keys, Defender real-time protection setting, SMBv1 setting, and Remote Desktop NLA setting.

Build and run locally:

```bash
cargo check --workspace
cargo test --workspace
cargo run -p revivor-scan -- --project-dir . --format md --output revivor-scan-report.md
```

The standalone Windows leaf can be built with `cargo build -p revivor-scan --bin revivor-leaf --target x86_64-pc-windows-msvc` when that Rust target is installed. The leaf signs its inventory with a host-local Ed25519 key, calculates a SHA-256 digest, and submits it with a bearer token. `./revivor` creates/reuses that token under ignored `certs/`; local ingestion remains bound to `127.0.0.1:8181` over HTTP. The leaf client also supports HTTPS with a client certificate and trusted CA when `REVIVOR_AGENT_URL`, `REVIVOR_LEAF_CLIENT_CERT`, `REVIVOR_LEAF_CLIENT_KEY`, and `REVIVOR_LEAF_CA_CERT` are configured. Remote use requires an HTTPS/mTLS endpoint in front of the loopback-bound agent; this Working Prototype does not expose a remote listener.

The local SQLite advisory store accepts OSV JSON and CISA KEV JSON through the Rust library. Built-in offline review rules identify common AI package families without inventing CVE identifiers or claiming a version is vulnerable. Import a current, trusted advisory feed before treating version-matching results as a complete vulnerability assessment. Runtime reachability and ONNX anomaly context are recorded separately from advisory severity. Findings include control references for NDPA 2023, HIPAA, SOC 2 TSC, ISO/IEC 27001:2022, CIS Benchmarks, NIST AI RMF, and OWASP Top 10 for LLM; these mappings are informational and require organizational review.

Auto-fix is intentionally narrow: it can secure a scanner-identified `.env` file to mode `0600` after creating a private pre-change backup and validating the new mode. It does not silently upgrade software. Sinkhole shielding adds a deduplicated live Envoy route to the port-3001 quarantine service without restarting Envoy. The action does not claim that an eBPF LSM block was applied; kernel policy changes need a separately reviewed implementation.













## Performance & Concurrency Benchmarks

Tested locally with [`hey`](https://github.com) (`hey -n 1000 -c 100 -m GET`) comparing the unprotected FastAPI baseline (`:8000`) against the full Revivor-protected stack (`:10000` — Envoy + Rust Proxy-Wasm + Rust `moka` cache + Linux eBPF LSM + local ONNX):

| Metric (1,000 Requests @ 100 Concurrent) | Unprotected (`:8000`) | Revivor-Protected (`:10000`) | Impact |
| :--- | :--- | :--- | :--- |
| **Success Rate (`HTTP 200`)** | `1,000 / 1,000` (**100%**) | `1,000 / 1,000` (**100%**) | Zero dropped connections or false blocks |
| **Throughput** | `145.44 req/sec` | `150.26 req/sec` | **`+4.82 req/sec`** (faster total batch: `6.66s` vs `6.88s`) |
| **Median Latency (`p50`)** | `57.8 ms` | `75.3 ms` | **`+17.5 ms`** full-stack inspection overhead |
| **90th Percentile (`p90`)** | `308.9 ms` | `259.8 ms` | **`-49.1 ms` faster** via Envoy connection pooling |
| **99th Percentile (`p99`)** | `5.60 s` | `5.74 s` | Within `0.14s` under single-core backend saturation |

<details>
<summary><strong>Click to view raw terminal benchmark screenshots (:8000 vs :10000)</strong></summary>
<br>

**Unprotected Baseline (`http://localhost:8000/dashboard`)**
<img src="assets/assetsbenchmark-8000.png.png" alt="Revivor Protected 1000 Request Benchmark" width="100%">


**Revivor-Protected Stack (`http://localhost:10000/dashboard`)**
<img src="assets/assetsbenchmark-10000.png.png" alt="Revivor Protected 1000 Request Benchmark" width="100%">

</details>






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
./revivor
# or explicitly:
./revivor start
```

`./revivor --version` and `./revivor -v` print `Revivor Runtime Security Framework v0.1.0 (Working Prototype)`; `./revivor --help` prints usage. Startup identifies the stack as **v0.1.0 (Working Prototype)** and **Local Loopback Verification (127.0.0.1)**. The end-to-end stack has been validated on local loopback/WSL2 infrastructure. The launcher starts the Rust agent, FastAPI dashboard, loopback quarantine listener, and Envoy over loopback HTTP, checks ports and mount state, waits for each service, and stops the processes it started when interrupted. It also creates a local Ed25519 signing pair in the ignored `certs/` folder if one is absent, reuses it on later starts, and exports the paths to the dashboard process. No signing-key environment setup is needed. Do not send sensitive information over these unencrypted prototype endpoints. TLS/mTLS is planned for v0.2.

## Pre-Hardening Verification Gauntlet (v0.1.0 Sign-Off)

Before v0.2.0 production hardening, Revivor v0.1.0 (Working Prototype) completed the seven-stage `strict-loopback-benign` verification gauntlet. This is a local prototype verification result, not a production-readiness or security guarantee.

- **Verdict:** `READY FOR PRODUCTION HARDENING`
- **Report ID:** `5eb2042a-691d-44c8-9073-a99f81306728`
- **Host:** Intel Pentium N3540 @ 2.16 GHz (4 cores, 3.77 GiB RAM); Linux 6.18.58.1 (WSL2); Envoy 1.40.2; rustc 1.90.0; Python 3.10.12; PRNG seed 24301.
- **Elapsed / peak RSS:** 297.45 seconds; 244.99 MiB (256,921,600 bytes) across Envoy, FastAPI, and the Rust agent. FastAPI RSS delta was 0 B; Rust-agent RSS delta was +0.48 MiB.

| Stage | Verification domain | Measured result | Threshold | Status |
|---|---|---|---|---|
| 1 | Supply-chain integrity and tamper gate | 5/5 runtime artifact SHA-256 digests matched; modified-byte test detected tampering. | 5/5 verified and tamper rejected | PASS |
| 2 | Loopback keep-alive benchmark (`:8000` vs. `:10000`) | 2,000 requests per endpoint at 16 workers; both returned 2,000/2,000 HTTP 200 with zero request errors. Baseline: 19.26 req/s, p50 492.27 ms, p95 2,661.57 ms, p99 4,473.37 ms, p99.9 5,997.77 ms. Protected: 17.32 req/s, p50 544.24 ms, p95 2,849.47 ms, p99 4,560.03 ms, p99.9 7,374.60 ms. | At least 99.9% HTTP 200 on both | PASS |
| 3 | Unique session continuity and RSS bound | 500/500 session records retrieved; zero mismatches; agent RSS delta +0.48 MiB. | 100% continuity; RSS growth <=512 MiB | PASS |
| 4 | ONNX hot reload under traffic | Five model pointer swaps and five healthy reload calls; 80/80 concurrent requests succeeded. | Live swap and 100% concurrent traffic | PASS |
| 5 | Quarantine routing and canary capture | Benign probe reached the `:3001` sinkhole with `x-revivor-quarantine: true` and a captured canary. | Header and canary observed | PASS |
| 6 | Ed25519 signing and negative tamper check | PDF signature and visible content verified; altered evidence bundle rejected. | Valid signature and tamper rejected | PASS |
| 7 | Environment fingerprint | Hardware, runtime versions, and seed 24301 recorded in the signed payload. | Fingerprint included in signed payload | PASS |

### Signed artifacts and reproduction

- [Signed Gauntlet PDF](./benchmarks/gauntlet_report.pdf)
- [Canonical evidence bundle](./benchmarks/gauntlet_report.evidence.json)
- [Machine-readable scorecard](./benchmarks/gauntlet_scorecard.json)
- [Ed25519 public verification key](./certs/revivor_signing_public.pem)

Verify either signed artifact with the committed public key:

```bash
./verify_report.py benchmarks/gauntlet_report.pdf --public-key certs/revivor_signing_public.pem
./verify_report.py benchmarks/gauntlet_report.evidence.json --public-key certs/revivor_signing_public.pem
```

To reproduce the local run, start the stack in one terminal and execute the suite from another:

```bash
# Terminal 1
./revivor

# Terminal 2
ulimit -n 65535
./revivor gauntlet
```

## Phase 1: Afternoon Audit Dashboard & Drift Test Kit

The Phase 1 test kit is dependency-light and runs locally. Its baseline (`:8000`) and protected (`:10000`) presets measure response latency and active-session survival; run an audit against each to compare overhead and behavior under simulated probe pressure. The dashboard also includes:

- **Multi-Vector 4-Wave Adversarial Drill** (`test-kit/chaos_drill.py`): one click starts 50 concurrent legitimate session checks, a fixed burst of 40 anomalous `/ai` requests (up to 16 concurrent), a benign child-process kernel telemetry probe, and a recovery check. The scorecard reports observed results; it does not force an LSM denial or guarantee production availability.
- **Chaos Sinkhole & Tarpit** (`:3001`): Envoy Proxy-Wasm reroutes quarantined requests to the local async sinkhole, which delays responses without blocking the dashboard, returns unique canary tokens, and records timestamp, path, method, User-Agent, and request-body SHA-256.
- **Host stack SHA-256 verification**: startup and every technical report generation verify the Envoy binary, Proxy-Wasm module, eBPF object, Rust agent binary, and active ONNX model against root-level `integrity_manifest.json`. The report records both startup and report-time hashes/statuses. `/health` returns the cached startup integrity result and reports `degraded` when any required component is missing or mismatched.
- **Manifest generation helper**: `./generate_manifest.py --project-dir .` scans live Envoy/healing-daemon processes and project build outputs and writes root-level `integrity_manifest.json`. `./scripts/build_and_manifest.sh` compiles the Rust daemon, Proxy-Wasm module, and eBPF object, then regenerates the manifest; it exits unsuccessfully if a required artifact is not found. On app startup, a missing manifest is initialized once with a warning; an existing manifest is never rewritten, and drift produces a critical log alert. Generated hashes capture current local files and do not prove trusted origin, so protect the baseline and only refresh it through a trusted build/release process. Set `REVIVOR_INTEGRITY_MANIFEST` to use another manifest path.
- **Optional browser Web Crypto SHA-256 verification**: checks an operator-supplied firmware, software update, or client binary in the browser without uploading it. If submitted, the technical report records its computed/expected hash and only considers it verified when the two valid SHA-256 values match. A local baseline alone does not establish vendor authenticity.
- **Full-stack compliance exports**: **Download Technical Report (.md)** creates a formal auditor-oriented report with a UUID, timestamp, control effectiveness matrix, loopback HTTP transport status, automated host-stack and optional browser artifact SHA-256 tables, percentiles and throughput, drill scorecard, and IOC table. **Download / Print Technical PDF** creates a server-rendered, Ed25519-signed PDF and downloads its matching `.evidence.json` bundle. Both carry the same canonical payload, digest, signature, report ID, timestamp, and signer fingerprint. **Download / Print Plain-English PDF** opens a printable briefing with everyday explanations and next steps; **Print Live Dashboard** prints the current dashboard.
- **Enterprise SOC dashboard**: deep obsidian/slate interface, loopback HTTP / TLS-mTLS-planned badge, four stack health cards, drill panel, sinkhole table, Web Crypto verifier, and a bottom export action bar. The browser-side firmware hash stays local and is not uploaded.

The report's Nigeria NDPA 2023, ISO 27001, SOC 2, and HIPAA section is an informational control-alignment summary—not legal advice, certification, or proof of compliance. Unavailable telemetry is identified as unavailable rather than counted as zero.

#### How the Technical Report calculates concurrent p50–p99 latency

The integrated `./revivor` launcher starts the 500-request, 25-worker baseline (`http://127.0.0.1:8000/`) and protected (`http://127.0.0.1:10000/`) benchmarks asynchronously in the background after the services come up. **Report exports do not start or wait for these load tests**: they use the latest completed benchmark, or clearly show it as unavailable while the background run is pending. This prevents Markdown and PDF downloads from repeatedly generating 1,000 HTTP requests. Before each timed endpoint run, the benchmark sends 20 warm-up requests; these are discarded from metrics. It uses `httpx.AsyncClient`, an `asyncio.Semaphore(25)`, and `time.perf_counter()` to measure request round-trip latency and total timed wall-clock duration.

For each endpoint, completed HTTP responses (including non-2xx responses) are sorted from shortest to longest. The report uses the **nearest-rank percentile**: for `n` completed responses and percentile `p`, it selects one-based rank `ceil(p × n / 100)`. With all 500 responses completed, **p50 is sample 250, p90 sample 450, p95 sample 475, and p99 sample 495**. Percentiles are shown in milliseconds rounded to two decimal places. Timed-out or transport-failed requests have no latency sample; they are counted as errors. The HTTP success rate is separately calculated as `2xx responses / all 500 timed requests`, and concurrent throughput is `500 / timed wall-clock seconds`.

The report calculates proxy latency overhead as the protected percentile minus the baseline percentile (`:10000 - :8000`) for p50 and p95. This report-time benchmark does not require a separate Afternoon Audit run, but **both the direct baseline on port `8000` and protected listener on port `10000` must be running**. These measurements are a bounded local concurrency test, not a production-scale load test or guarantee of production latency; actual results depend on the machine, target health, and system load when generated. The four-wave adversarial drill is a separate test.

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
./revivor
```

The runner starts the Rust agent, FastAPI dashboard, loopback quarantine listener, and Envoy over HTTP, checks ports, validates Envoy configuration, waits for service readiness, and stops the processes it started when interrupted. This is v0.1.0 Working Prototype behavior, validated on local loopback/WSL2 infrastructure. Open `http://127.0.0.1:10000/dashboard`.

The default audit target is the Revivor-protected Envoy listener at `http://127.0.0.1:10000`. Use **Unprotected baseline (:8000)** to compare direct traffic with the same FastAPI service without Envoy. The live stack banner reports the loopback HTTP transport posture; the connection is not encrypted, and unavailable components are shown as unavailable rather than treated as protected.

The dashboard also exposes **Chaos Sinkhole Captures** and a **Run Extreme Chaos Drill** action. The drill is fixed to loopback services: 50 concurrent session checks, at most 40 `/ai` requests with no more than 16 concurrent, and a harmless child-process telemetry check. It reports actual observed sinkhole and eBPF telemetry; it does not change kernel policy or force an LSM denial. Downloadable Markdown and printable HTML reports include its four-metric scorecard.

Use the bottom **Complete Full-Stack Audit Report** action bar for all four exports: **Technical `.md`**, **Technical PDF**, **Plain-English PDF**, and **Live Dashboard Print**. The signed technical PDF contains the same GRC evidence as the Markdown report in a print-ready layout. Reports include live eBPF, Rust/moka, Envoy, ONNX, transport, performance, sinkhole, drill, and browser-local firmware checksum evidence when available. NDPA, ISO 27001, SOC 2, and HIPAA references are informational control mappings, not legal advice or certification.

#### Signed technical PDF setup and verification

The `./revivor` command automatically creates or reuses the local Ed25519
signing key pair under ignored `certs/` and exports the key paths to FastAPI.
It never overwrites an existing private key and fails if the public/private
pair does not match. The technical PDF endpoint uses Playwright Chromium to render the report HTML,
then `pypdf` embeds the Ed25519 signature and canonical evidence fields in the
PDF Info dictionary. The same signed values are written to
`reports/report_<report_id>.evidence.json`; the dashboard downloads both files.
The canonical JSON is signed before PDF metadata is added, so the signature is
not a hash of the changing PDF byte stream. Verification checks the canonical
digest, trusted public-key fingerprint, Ed25519 signature, visible report ID,
control statuses, and visible SHA-256 values.

Provision a key pair on the host through your approved key-management process.
For standalone manual app launches only, OpenSSL can create one:

```bash
mkdir -p certs
chmod 700 certs
openssl genpkey -algorithm Ed25519 -out certs/revivor_signing_private.pem
chmod 600 certs/revivor_signing_private.pem
openssl pkey -in certs/revivor_signing_private.pem -pubout -out certs/revivor_signing_public.pem
export REVIVOR_SIGNING_PRIVATE_KEY="$PWD/certs/revivor_signing_private.pem"
export REVIVOR_SIGNING_PUBLIC_KEY="$PWD/certs/revivor_signing_public.pem"
.venv/bin/playwright install chromium
```

On a fresh Ubuntu/Debian host, install Chromium's operating-system libraries
and Playwright's matching browser build for the same Unix account that runs
FastAPI:

```bash
.venv/bin/pip install -r test-kit/requirements.txt
sudo .venv/bin/python -m playwright install-deps chromium
.venv/bin/python -m playwright install chromium
```

`playwright install-deps` supplies shared libraries such as `libnspr4` and
fonts; `playwright install chromium` downloads the compatible headless
Chromium/Chrome-for-Testing binaries into that account's Playwright cache.
The app links these automatically through `playwright.chromium.launch()`.
Ubuntu's `chromium-browser` apt package is a Snap transition package rather
than a standalone Chromium binary, so use Playwright's browser installer here.

The application does not create, replace, or silently rotate signing keys.
Keep the private key out of source control and backups intended for auditors;
distribute the trusted public key through an authenticated channel. Set
`REVIVOR_REPORT_OUTPUT_DIR` to change the default local `reports/` output folder.
Verify either file with:

```bash
./verify_report.py reports/report_<report_id>.pdf
./verify_report.py reports/report_<report_id>.evidence.json
```

The matching API accepts a PDF or evidence bundle as multipart form field
`file` at `POST /api/v1/verify-report`. A valid signature alone does not make
the report a regulatory certification.

**Audit Submission Workflow:** Non-technical leaders use the Plain-English Executive PDF to understand system health and regulatory alignment. Submit it together with the Technical Report (`.md` or Technical PDF) as supporting evidence during formal compliance audits. A formal auditor or qualified compliance professional must verify statutory applicability and independent certification status.

The quarantine listener asynchronously delays each request by 1.5 seconds by default. Set `REVIVOR_QUARANTINE_DELAY_SECONDS` to a value from `0` to `30` before starting `./revivor` to adjust the tarpit delay. Its loopback HTTP endpoint is `http://127.0.0.1:3001/api/captures`; the dashboard reads it through the local FastAPI service. Captures contain the source path, method, truncated User-Agent, body SHA-256, and unique canary token; only the latest 500 records are retained.

### Start the dashboard by itself

```bash
python3 -m venv .venv
.venv/bin/pip install -r test-kit/requirements.txt
.venv/bin/python -m uvicorn app:app --app-dir test-kit --host 127.0.0.1 --port 8000
```

This standalone listener uses loopback HTTP. Open:

```text
http://127.0.0.1:8000/dashboard
```

For the full experience, run `./revivor` and open `http://127.0.0.1:10000/dashboard`. WSL users can open that URL in Windows or run:

```bash
explorer.exe http://localhost:10000/dashboard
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

Current `rust-agent` development work includes macOS and Windows sensor
adapters using the same normalized telemetry features and `/health` response
(`sensor_backend` identifies the selected adapter; `ebpf_loaded` remains as a
compatibility field). macOS exec enforcement requires the Endpoint Security
entitlement, root privileges, and user approval. Windows ETW observation can
require Administrator privileges; WFP outbound blocking requires an elevated
token. When native permissions are unavailable, the daemon reports degraded
sensor status while keeping its HTTP and ONNX APIs available.

### Cross-platform sensor work and verification status

This section records work in progress and is not a claim that the adapters are
already part of a released build.

- Linux: `cargo check --manifest-path rust-agent/Cargo.toml` and the Rust agent
  test suite pass on the Linux host.
- Windows GNU: the adapter passed `cargo check` for
  `x86_64-pc-windows-gnu` using MinGW. ONNX Runtime does not provide a binary
  for that target, so the cross-check temporarily used the dynamic-loading
  feature; the production manifest was restored afterward. This validates Rust
  compilation, not a runnable Windows build or WFP behavior.
- Windows MSVC and macOS: not cross-checked here. MSVC validation requires the
  Windows MSVC build tools; macOS validation requires Apple's SDK. Run those
  checks on native Windows and macOS CI runners. Platform-specific sensor tests
  also need to be run on their respective native hosts.

To compile the release daemon, Proxy-Wasm module, and eBPF object and then
refresh the root integrity baseline, run `./scripts/build_and_manifest.sh`.
The hook stops with a non-zero exit if any required component cannot be found.
Do not use the generated local hashes as trusted publisher signatures; protect
the manifest and refresh it only from an approved build process.


Current `rust-agent` development work includes macOS and Windows sensor
adapters using the same normalized telemetry features and `/health` response
(`sensor_backend` identifies the selected adapter; `ebpf_loaded` remains as a
compatibility field). macOS exec enforcement requires the Endpoint Security
entitlement, root privileges, and user approval. Windows ETW observation can
require Administrator privileges; WFP outbound blocking requires an elevated
token. When native permissions are unavailable, the daemon reports degraded
sensor status while keeping its HTTP and ONNX APIs available.

### Cross-platform sensor work and verification status

This section records work in progress and is not a claim that the adapters are
already part of a released build.

- Linux: `cargo check --manifest-path rust-agent/Cargo.toml` and the Rust agent
  test suite pass on the Linux host.
- Windows GNU: the adapter passed `cargo check` for
  `x86_64-pc-windows-gnu` using MinGW. ONNX Runtime does not provide a binary
  for that target, so the cross-check temporarily used the dynamic-loading
  feature; the production manifest was restored afterward. This validates Rust
  compilation, not a runnable Windows build or WFP behavior.
- Windows MSVC and macOS: not cross-checked here. MSVC validation requires the
  Windows MSVC build tools; macOS validation requires Apple's SDK. Run those
  checks on native Windows and macOS CI runners. Platform-specific sensor tests
  also need to be run on their respective native hosts.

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
quarantine reroute from a normal upstream response. `./revivor` starts the
upstreams before Envoy. The listener and admin interface are
loopback-only. Do not expose the unauthenticated rules API to untrusted
networks.

The quarantine responder is an async FastAPI service. It records local request
metadata and returns a unique canary token after its configurable, non-blocking
delay. Capture telemetry is exposed at `/api/captures` and is held in memory
(latest 500 records). The local chaos drill has fixed loopback destinations and
bounded request counts; its kernel probe observes a benign child execution and
does not inject denials or alter eBPF policy. A reported blocked-syscall count
is based only on observed LSM telemetry.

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
automatically. `./revivor` performs the same checks with `sudo`. The agent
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
