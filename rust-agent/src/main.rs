use std::{
    collections::{HashSet, VecDeque},
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
    process::Command,
    sync::{
        mpsc::{sync_channel, SyncSender, TrySendError},
        Arc, Mutex, RwLock,
    },
    thread,
    time::Duration,
};

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Json},
    routing::{get, post},
    Router,
};
use libbpf_rs::{MapCore, ObjectBuilder, RingBufferBuilder};
use moka::future::Cache;
use ort::{session::Session, value::Tensor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct KernelEvent {
    timestamp_ns: u64,
    pid: u32,
    tgid: u32,
    kind: u32,
    action: u32,
    comm: [u8; 16],
}

#[derive(Clone, Debug, Serialize)]
struct TelemetryEvent {
    timestamp_ns: u64,
    pid: u32,
    tgid: u32,
    kind: &'static str,
    action: &'static str,
    comm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    anomaly_score: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    model_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_trigger: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    ebpf_loaded: bool,
    onnx_loaded: bool,
    model_version: Option<String>,
    event_count: u64,
    blocked_events: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SessionRecord {
    session_id: String,
    preserved: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum RerouteTarget {
    Primary,
    Quarantine,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum ProxyAction {
    Block,
    Reroute { target: RerouteTarget },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ProxyRule {
    id: String,
    path_prefix: String,
    #[serde(flatten)]
    action: ProxyAction,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct ProxyRulesSnapshot {
    revision: u64,
    rules: Vec<ProxyRule>,
}

#[derive(Deserialize)]
struct ProxyRulesUpdate {
    rules: Vec<ProxyRule>,
}

const AUTO_EBPF_RULE_ID: &str = "auto-ebpf-ai-quarantine";
const AUTO_EBPF_RULE_PREFIX: &str = "auto-ebpf-";
const AUTO_EBPF_PATH_PREFIX: &str = "/ai";

#[derive(Clone, Default)]
struct TelemetryState {
    events: Arc<Mutex<VecDeque<TelemetryEvent>>>,
}

#[derive(Clone)]
struct AppState {
    telemetry: TelemetryState,
    sessions: Cache<String, SessionRecord>,
    ebpf_loaded: Arc<std::sync::atomic::AtomicBool>,
    model: Arc<RwLock<Option<Arc<LoadedModel>>>>,
    model_path: PathBuf,
    denied_samples_path: PathBuf,
    event_sender: SyncSender<TelemetryEvent>,
    proxy_rules: Arc<RwLock<ProxyRulesSnapshot>>,
}

struct LoadedModel {
    session: Mutex<Session>,
    version: String,
}

struct InferenceResult {
    score: f32,
    anomalous: bool,
    model_version: String,
}

const FEATURE_WINDOW_NS: u64 = 60_000_000_000;
const MIN_EVENTS_FOR_MODEL_RULE: usize = 8;
const MAX_DENIED_SAMPLE_BYTES: u64 = 8 * 1024 * 1024;
const MODEL_FEATURE_COUNT: usize = 5;

impl AppState {
    fn process_event(&self, mut event: TelemetryEvent) {
        let (features, window_events) = {
            let mut events = self
                .telemetry
                .events
                .lock()
                .expect("telemetry lock poisoned");
            let cutoff = event.timestamp_ns.saturating_sub(FEATURE_WINDOW_NS);
            while events
                .front()
                .is_some_and(|previous| previous.timestamp_ns < cutoff)
            {
                events.pop_front();
            }
            events.push_back(event.clone());
            if events.len() > 1000 {
                events.pop_front();
            }

            let mut exec_count = 0usize;
            let mut outbound_connections = 0usize;
            let mut denied_events = 0usize;
            let mut processes = HashSet::new();
            let mut window_events = 0usize;
            for item in events.iter().filter(|item| item.timestamp_ns >= cutoff) {
                window_events += 1;
                match item.kind {
                    "exec" => exec_count += 1,
                    "network" => outbound_connections += 1,
                    _ => {}
                }
                if item.action == "blocked" {
                    denied_events += 1;
                }
                processes.insert(item.comm.as_str());
            }
            (
                [
                    exec_count as f32,
                    outbound_connections as f32,
                    processes.len() as f32,
                    denied_events as f32,
                    window_events as f32,
                ],
                window_events,
            )
        };

        let inference = match self.infer(features) {
            Ok(result) => result,
            Err(error) => {
                tracing::warn!(%error, "ONNX inference failed for eBPF telemetry");
                None
            }
        };
        let denied = event.action == "blocked";
        if let Some(result) = &inference {
            event.anomaly_score = Some(result.score);
            event.model_version = Some(result.model_version.clone());
        }

        let model_anomaly = inference.as_ref().is_some_and(|result| result.anomalous);
        let rule_reason = automatic_rule_reason(denied, model_anomaly, window_events);
        if denied {
            self.append_denied_sample(features);
        }
        if let Some(reason) = rule_reason {
            event.rule_trigger = Some(reason.to_string());
            match self.install_auto_quarantine_rule() {
                Ok(true) => {
                    tracing::warn!(
                        pid = event.pid,
                        tgid = event.tgid,
                        comm = %event.comm,
                        reason,
                        "installed automatic quarantine rule"
                    );
                }
                Ok(false) => {}
                Err(error) => {
                    tracing::error!(%error, "could not install automatic quarantine rule")
                }
            }
        }

        let mut events = self
            .telemetry
            .events
            .lock()
            .expect("telemetry lock poisoned");
        if let Some(recorded) = events.iter_mut().rev().find(|recorded| {
            recorded.timestamp_ns == event.timestamp_ns
                && recorded.pid == event.pid
                && recorded.tgid == event.tgid
                && recorded.kind == event.kind
        }) {
            recorded.anomaly_score = event.anomaly_score;
            recorded.model_version = event.model_version;
            recorded.rule_trigger = event.rule_trigger;
        }
    }

    fn infer(
        &self,
        features: [f32; MODEL_FEATURE_COUNT],
    ) -> Result<Option<InferenceResult>, String> {
        let model = self
            .model
            .read()
            .map_err(|_| "model state is unavailable".to_string())?
            .clone();
        let Some(model) = model else {
            return Ok(None);
        };
        let mut session = model
            .session
            .lock()
            .map_err(|_| "ONNX session is unavailable".to_string())?;
        let input = Tensor::<f32>::from_array(([1usize, MODEL_FEATURE_COUNT], features.to_vec()))
            .map_err(|error| error.to_string())?;
        let outputs = session
            .run(ort::inputs!["features" => input])
            .map_err(|error| error.to_string())?;
        let score = outputs["anomaly_score"]
            .try_extract_tensor::<f32>()
            .map_err(|error| error.to_string())?
            .1
            .first()
            .copied()
            .ok_or_else(|| "ONNX anomaly_score output was empty".to_string())?;
        let anomalous = outputs["is_anomaly"]
            .try_extract_tensor::<i64>()
            .map_err(|error| error.to_string())?
            .1
            .first()
            .is_some_and(|label| *label != 0);
        Ok(Some(InferenceResult {
            score,
            anomalous,
            model_version: model.version.clone(),
        }))
    }

    fn append_denied_sample(&self, features: [f32; MODEL_FEATURE_COUNT]) {
        let path = &self.denied_samples_path;
        let result = (|| -> Result<(), Box<dyn std::error::Error>> {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            if file.metadata()?.len() >= MAX_DENIED_SAMPLE_BYTES {
                tracing::warn!(
                    path = %path.display(),
                    "denied-sample capture reached its size limit"
                );
                return Ok(());
            }
            serde_json::to_writer(
                &mut file,
                &serde_json::json!({
                    "exec_count": features[0],
                    "outbound_connections": features[1],
                    "unique_processes": features[2],
                    "denied_events": features[3],
                    "events_per_minute": features[4],
                }),
            )?;
            file.write_all(b"\n")?;
            Ok(())
        })();
        if let Err(error) = result {
            tracing::error!(%error, "could not persist explicit LSM-denial feature sample");
        }
    }

    fn install_auto_quarantine_rule(&self) -> Result<bool, String> {
        let mut current = self
            .proxy_rules
            .write()
            .map_err(|_| "proxy rule state is unavailable".to_string())?;
        if current
            .rules
            .iter()
            .any(|rule| rule.id == AUTO_EBPF_RULE_ID)
        {
            return Ok(false);
        }
        if current.rules.len() >= 256 {
            return Err("at most 256 proxy rules may be installed".to_string());
        }

        current.rules.insert(
            0,
            ProxyRule {
                id: AUTO_EBPF_RULE_ID.to_string(),
                path_prefix: AUTO_EBPF_PATH_PREFIX.to_string(),
                action: ProxyAction::Reroute {
                    target: RerouteTarget::Quarantine,
                },
            },
        );
        current.revision = current.revision.saturating_add(1);
        Ok(true)
    }

    fn snapshot(&self) -> (u64, u64) {
        let events = self
            .telemetry
            .events
            .lock()
            .expect("telemetry lock poisoned");
        let blocked = events
            .iter()
            .filter(|event| event.action == "blocked")
            .count();
        (events.len() as u64, blocked as u64)
    }

    fn model_version(&self) -> Result<Option<String>, String> {
        self.model
            .read()
            .map(|model| model.as_ref().map(|loaded| loaded.version.clone()))
            .map_err(|_| "model state is unavailable".to_string())
    }
}

fn automatic_rule_reason(
    explicit_lsm_deny: bool,
    model_anomaly: bool,
    window_events: usize,
) -> Option<&'static str> {
    if explicit_lsm_deny {
        Some("explicit_lsm_deny")
    } else if model_anomaly && window_events >= MIN_EVENTS_FOR_MODEL_RULE {
        Some("onnx_anomaly")
    } else {
        None
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    ensure_kernel_filesystems()?;

    let ebpf_loaded = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (event_sender, event_receiver) = sync_channel(8192);
    let model_path = std::env::var_os("REVIVOR_MODEL_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../ml-pipeline/models/active_model.onnx")
        });
    let state = AppState {
        telemetry: TelemetryState::default(),
        sessions: Cache::builder()
            .max_capacity(10_000)
            .time_to_idle(Duration::from_secs(15 * 60))
            .build(),
        ebpf_loaded,
        model: Arc::new(RwLock::new(None)),
        model_path,
        denied_samples_path: denied_samples_path(),
        event_sender,
        proxy_rules: Arc::new(RwLock::new(ProxyRulesSnapshot::default())),
    };

    let event_state = state.clone();
    let _event_worker = thread::Builder::new()
        .name("revivor-telemetry".to_string())
        .spawn(move || {
            while let Ok(event) = event_receiver.recv() {
                event_state.process_event(event);
            }
        })?;

    let app_state = state.clone();
    tokio::spawn(async move {
        if let Err(error) = run_sensor(app_state).await {
            tracing::warn!(%error, "eBPF sensor unavailable");
        }
    });

    let model_state = state.clone();
    tokio::spawn(async move {
        watch_model(model_state).await;
    });

    let app = Router::new()
        .route("/health", get(health))
        .route("/api/events", get(events))
        .route("/api/ml/reload", post(reload_model_endpoint))
        .route(
            "/api/envoy/rules",
            get(get_proxy_rules).put(update_proxy_rules),
        )
        .route(
            "/api/sessions/{session_id}",
            get(get_session).post(preserve_session),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8181").await?;
    tracing::info!("Revivor Rust agent listening on http://127.0.0.1:8181");
    axum::serve(listener, app).await?;
    Ok(())
}

fn ensure_kernel_filesystems() -> Result<(), Box<dyn std::error::Error>> {
    let tracing_path = "/sys/kernel/tracing";
    let security_path = "/sys/kernel/security";
    let syscall_events_path = format!("{tracing_path}/events/syscalls");

    if !is_mountpoint(tracing_path)? || !PathBuf::from(&syscall_events_path).is_dir() {
        mount_kernel_filesystem("tracefs", tracing_path)?;
    }
    if !PathBuf::from(&syscall_events_path).is_dir() {
        return Err(format!(
            "syscall tracepoints are unavailable at {syscall_events_path} after mounting tracefs"
        )
        .into());
    }

    if !is_mountpoint(security_path)? {
        mount_kernel_filesystem("securityfs", security_path)?;
    }

    Ok(())
}

fn is_mountpoint(path: &str) -> Result<bool, std::io::Error> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    Ok(mountinfo
        .lines()
        .filter_map(|line| line.split_whitespace().nth(4))
        .any(|mountpoint| mountpoint == path))
}

fn mount_kernel_filesystem(
    filesystem: &str,
    target: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(target)?;
    let output = Command::new("mount")
        .args(["-t", filesystem, filesystem, target])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "could not mount {filesystem} at {target}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    tracing::info!(filesystem, target, "mounted kernel filesystem");
    Ok(())
}

async fn health(
    State(state): State<AppState>,
) -> Result<Json<HealthResponse>, (StatusCode, String)> {
    let (event_count, blocked_events) = state.snapshot();
    let model_version = state
        .model_version()
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?;
    Ok(Json(HealthResponse {
        status: "ok",
        ebpf_loaded: state.ebpf_loaded.load(std::sync::atomic::Ordering::Relaxed),
        onnx_loaded: model_version.is_some(),
        model_version,
        event_count,
        blocked_events,
    }))
}

async fn events(State(state): State<AppState>) -> Json<Vec<TelemetryEvent>> {
    let events = state
        .telemetry
        .events
        .lock()
        .expect("telemetry lock poisoned");
    Json(events.iter().cloned().collect())
}

async fn reload_model_endpoint(
    State(state): State<AppState>,
) -> (StatusCode, Json<serde_json::Value>) {
    match reload_model(&state).await {
        Ok(ModelReload::Reloaded(version)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "onnx_loaded": true,
                "model_version": version,
                "reloaded": true
            })),
        ),
        Ok(ModelReload::Unchanged(version)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "onnx_loaded": true,
                "model_version": version,
                "reloaded": false
            })),
        ),
        Ok(ModelReload::Missing) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error":"ONNX model artifact was not found"})),
        ),
        Err(error) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error":error})),
        ),
    }
}

async fn get_session(
    State(state): State<AppState>,
    axum::extract::Path(session_id): axum::extract::Path<String>,
) -> impl IntoResponse {
    match state.sessions.get(&session_id).await {
        Some(record) => (StatusCode::OK, Json(record).into_response()),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error":"session not found"})).into_response(),
        ),
    }
}

async fn preserve_session(
    State(state): State<AppState>,
    axum::extract::Path(session_id): axum::extract::Path<String>,
) -> Json<SessionRecord> {
    let record = SessionRecord {
        session_id,
        preserved: true,
    };
    state
        .sessions
        .insert(record.session_id.clone(), record.clone())
        .await;
    Json(record)
}

async fn get_proxy_rules(
    State(state): State<AppState>,
) -> Result<Json<ProxyRulesSnapshot>, (StatusCode, String)> {
    state
        .proxy_rules
        .read()
        .map(|snapshot| Json(snapshot.clone()))
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "proxy rule state is unavailable".to_string(),
            )
        })
}

async fn update_proxy_rules(
    State(state): State<AppState>,
    Json(update): Json<ProxyRulesUpdate>,
) -> Result<Json<ProxyRulesSnapshot>, (StatusCode, String)> {
    validate_proxy_rules(&update.rules).map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    if update
        .rules
        .iter()
        .any(|rule| rule.id.starts_with(AUTO_EBPF_RULE_PREFIX))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "auto-ebpf rule IDs are reserved for the sensor".to_string(),
        ));
    }

    let mut current = state.proxy_rules.write().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "proxy rule state is unavailable".to_string(),
        )
    })?;
    let auto_rules: Vec<_> = current
        .rules
        .iter()
        .filter(|rule| rule.id.starts_with(AUTO_EBPF_RULE_PREFIX))
        .cloned()
        .collect();
    if auto_rules.len() + update.rules.len() > 256 {
        return Err((
            StatusCode::BAD_REQUEST,
            "at most 256 proxy rules may be installed".to_string(),
        ));
    }
    let mut rules = auto_rules;
    rules.extend(update.rules);
    let snapshot = ProxyRulesSnapshot {
        revision: current.revision.saturating_add(1),
        rules,
    };
    *current = snapshot.clone();
    Ok(Json(snapshot))
}

fn validate_proxy_rules(rules: &[ProxyRule]) -> Result<(), String> {
    if rules.len() > 256 {
        return Err("at most 256 proxy rules may be installed".to_string());
    }

    let mut ids = HashSet::with_capacity(rules.len());
    for rule in rules {
        if rule.id.is_empty()
            || rule.id.len() > 64
            || !rule
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err("rule IDs must be 1-64 ASCII letters, digits, '-' or '_'".to_string());
        }
        if !ids.insert(&rule.id) {
            return Err(format!("duplicate proxy rule ID: {}", rule.id));
        }
        if rule.path_prefix.is_empty()
            || rule.path_prefix.len() > 1024
            || !rule.path_prefix.starts_with('/')
            || rule
                .path_prefix
                .bytes()
                .any(|byte| byte.is_ascii_control() || matches!(byte, b'?' | b'#' | b'\\'))
        {
            return Err(format!(
                "rule {} must use a valid absolute URL path prefix",
                rule.id
            ));
        }
    }
    Ok(())
}

async fn run_sensor(state: AppState) -> Result<(), Box<dyn std::error::Error>> {
    let object_bytes = include_bytes!(env!("REVIVOR_BPF_OBJECT"));
    if object_bytes.is_empty() {
        return Err("eBPF object is missing; generate ebpf-sensor/vmlinux.h and rebuild".into());
    }

    let open_object = ObjectBuilder::default()
        .open_memory(object_bytes)
        .map_err(|error| format!("could not open eBPF object: {error}"))?;
    let object = open_object
        .load()
        .map_err(|error| format!("could not load eBPF object: {error}"))?;

    let mut attachment_links = Vec::new();
    for program in object.progs_mut() {
        let program_name = program.name().to_string_lossy();
        let link = program
            .attach()
            .map_err(|error| format!("could not attach {program_name}: {error}"))?;
        attachment_links.push(link);
        tracing::info!(program = %program_name, "attached eBPF program");
    }

    let events_map = object
        .maps()
        .find(|map| map.name().to_string_lossy() == "events")
        .ok_or("events ring buffer map not found")?;
    let mut ring_builder = RingBufferBuilder::new();
    let callback_state = state.clone();
    ring_builder
        .add(&events_map, move |data| {
            if data.len() >= std::mem::size_of::<KernelEvent>() {
                let event =
                    unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<KernelEvent>()) };
                let comm_len = event
                    .comm
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(event.comm.len());
                let comm = String::from_utf8_lossy(&event.comm[..comm_len]).into_owned();
                let telemetry_event = TelemetryEvent {
                    timestamp_ns: event.timestamp_ns,
                    pid: event.pid,
                    tgid: event.tgid,
                    kind: match event.kind {
                        1 => "exec",
                        2 => "network",
                        _ => "unknown",
                    },
                    action: match event.action {
                        1 => "blocked",
                        _ => "observed",
                    },
                    comm,
                    anomaly_score: None,
                    model_version: None,
                    rule_trigger: None,
                };
                match callback_state.event_sender.try_send(telemetry_event) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        tracing::warn!("telemetry worker queue is full; eBPF event was dropped");
                    }
                    Err(TrySendError::Disconnected(_)) => {
                        tracing::error!("telemetry worker stopped; eBPF event was dropped");
                    }
                }
            }
            0
        })
        .map_err(|error| format!("could not register ring buffer: {error}"))?;
    let ring = ring_builder
        .build()
        .map_err(|error| format!("could not build ring buffer: {error}"))?;

    tracing::debug!(
        attached_links = attachment_links.len(),
        "retaining eBPF attachment links"
    );
    state
        .ebpf_loaded
        .store(true, std::sync::atomic::Ordering::Relaxed);
    loop {
        ring.poll(Duration::from_millis(100))
            .map_err(|error| format!("ring buffer poll failed: {error}"))?;
    }
}

fn denied_samples_path() -> PathBuf {
    std::env::var_os("REVIVOR_DENIED_SAMPLES_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../ml-pipeline/data/captured_denials.jsonl")
        })
}

enum ModelReload {
    Missing,
    Unchanged(String),
    Reloaded(String),
}

async fn reload_model(state: &AppState) -> Result<ModelReload, String> {
    let path = state.model_path.clone();
    let bytes = tokio::task::spawn_blocking(move || fs::read(path))
        .await
        .map_err(|error| format!("model file read task failed: {error}"))?;
    let bytes = match bytes {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ModelReload::Missing);
        }
        Err(error) => return Err(format!("could not read ONNX model: {error}")),
    };
    let version = format!("sha256:{:x}", Sha256::digest(&bytes));
    if let Some(current) = state.model_version()? {
        if current == version {
            return Ok(ModelReload::Unchanged(version));
        }
    }

    let session = tokio::task::spawn_blocking(move || {
        let session = Session::builder()
            .map_err(|error| error.to_string())?
            .commit_from_memory(&bytes)
            .map_err(|error| error.to_string())?;
        if !session.inputs.iter().any(|input| input.name == "features") {
            return Err("ONNX model must provide a 'features' input".to_string());
        }
        for output_name in ["anomaly_score", "is_anomaly"] {
            if !session
                .outputs
                .iter()
                .any(|output| output.name == output_name)
            {
                return Err(format!("ONNX model is missing '{output_name}' output"));
            }
        }
        Ok::<_, String>(session)
    })
    .await
    .map_err(|error| format!("ONNX session load task failed: {error}"))??;

    let candidate = Arc::new(LoadedModel {
        session: Mutex::new(session),
        version: version.clone(),
    });
    let previous = {
        let mut current = state
            .model
            .write()
            .map_err(|_| "model state is unavailable".to_string())?;
        if current
            .as_ref()
            .is_some_and(|loaded| loaded.version == version)
        {
            return Ok(ModelReload::Unchanged(version));
        }
        current.replace(candidate)
    };
    drop(previous);
    tracing::info!(model_version = %version, path = %state.model_path.display(), "activated ONNX model");
    Ok(ModelReload::Reloaded(version))
}

async fn watch_model(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(2));
    let mut last_error: Option<String> = None;
    loop {
        interval.tick().await;
        match reload_model(&state).await {
            Ok(ModelReload::Reloaded(version)) => {
                last_error = None;
                tracing::info!(%version, "model watcher activated updated ONNX model");
            }
            Ok(ModelReload::Unchanged(_)) => last_error = None,
            Ok(ModelReload::Missing) => {}
            Err(error) => {
                if last_error.as_deref() != Some(error.as_str()) {
                    tracing::error!(%error, "model watcher kept the previous ONNX session");
                    last_error = Some(error);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_block_and_reroute_rules() {
        let rules = vec![
            ProxyRule {
                id: "block-admin".to_string(),
                path_prefix: "/admin".to_string(),
                action: ProxyAction::Block,
            },
            ProxyRule {
                id: "quarantine-ai".to_string(),
                path_prefix: "/ai".to_string(),
                action: ProxyAction::Reroute {
                    target: RerouteTarget::Quarantine,
                },
            },
        ];

        assert!(validate_proxy_rules(&rules).is_ok());
    }

    #[test]
    fn rejects_invalid_paths_and_duplicate_ids() {
        let invalid_path = ProxyRule {
            id: "invalid-path".to_string(),
            path_prefix: "admin".to_string(),
            action: ProxyAction::Block,
        };
        assert!(validate_proxy_rules(&[invalid_path]).is_err());

        let duplicate_rules = vec![
            ProxyRule {
                id: "same".to_string(),
                path_prefix: "/one".to_string(),
                action: ProxyAction::Block,
            },
            ProxyRule {
                id: "same".to_string(),
                path_prefix: "/two".to_string(),
                action: ProxyAction::Block,
            },
        ];
        assert!(validate_proxy_rules(&duplicate_rules).is_err());
    }

    #[test]
    fn auto_rules_require_a_deny_or_sustained_model_anomaly() {
        assert_eq!(automatic_rule_reason(false, false, 100), None);
        assert_eq!(automatic_rule_reason(false, true, 7), None);
        assert_eq!(
            automatic_rule_reason(false, true, MIN_EVENTS_FOR_MODEL_RULE),
            Some("onnx_anomaly")
        );
        assert_eq!(
            automatic_rule_reason(true, false, 0),
            Some("explicit_lsm_deny")
        );
    }

    #[test]
    fn explicit_denials_install_one_auto_quarantine_rule() {
        let denied_path =
            std::env::temp_dir().join(format!("revivor-denials-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&denied_path);
        let (event_sender, _event_receiver) = sync_channel(8);
        let state = AppState {
            telemetry: TelemetryState::default(),
            sessions: Cache::builder().max_capacity(10).build(),
            ebpf_loaded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            model: Arc::new(RwLock::new(None)),
            model_path: PathBuf::from("nonexistent-model.onnx"),
            denied_samples_path: denied_path.clone(),
            event_sender,
            proxy_rules: Arc::new(RwLock::new(ProxyRulesSnapshot::default())),
        };
        let event = |action| TelemetryEvent {
            timestamp_ns: 1,
            pid: 7,
            tgid: 7,
            kind: "exec",
            action,
            comm: "worker".to_string(),
            anomaly_score: None,
            model_version: None,
            rule_trigger: None,
        };

        state.process_event(event("observed"));
        assert!(state
            .proxy_rules
            .read()
            .expect("proxy rule state")
            .rules
            .is_empty());

        state.process_event(event("blocked"));
        state.process_event(event("blocked"));
        let snapshot = state.proxy_rules.read().expect("proxy rule state");
        assert_eq!(snapshot.rules.len(), 1);
        assert_eq!(snapshot.rules[0].id, AUTO_EBPF_RULE_ID);
        assert_eq!(snapshot.rules[0].path_prefix, "/ai");
        assert!(matches!(
            snapshot.rules[0].action,
            ProxyAction::Reroute {
                target: RerouteTarget::Quarantine
            }
        ));
        drop(snapshot);
        let _ = std::fs::remove_file(denied_path);
    }
}
