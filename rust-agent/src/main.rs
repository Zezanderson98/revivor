use std::{
    collections::{HashSet, VecDeque},
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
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
use moka::future::Cache;
use ort::{session::Session, value::Tensor};
use sensor::{
    create_platform_sensor, EventAction, EventKind, NormalizedSecurityEvent, SensorProvider,
    WindowMetrics,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod sensor;

#[derive(Clone, Debug, Serialize)]
struct TelemetryEvent {
    timestamp_ns: u64,
    pid: u32,
    tgid: u32,
    kind: &'static str,
    action: &'static str,
    comm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    anomaly_score: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    model_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_trigger: Option<String>,
}

fn telemetry_from_normalized(event: NormalizedSecurityEvent) -> TelemetryEvent {
    TelemetryEvent {
        timestamp_ns: event.timestamp_ns,
        pid: event.pid,
        tgid: event.tgid,
        kind: match event.kind {
            EventKind::Exec => "exec",
            EventKind::Network => "network",
            EventKind::Other => "unknown",
        },
        action: match event.action {
            EventAction::Observed => "observed",
            EventAction::Blocked => "blocked",
        },
        comm: event.process_name,
        remote_address: event.remote_address,
        anomaly_score: None,
        model_version: None,
        rule_trigger: None,
    }
}

fn normalize_telemetry(event: &TelemetryEvent) -> NormalizedSecurityEvent {
    NormalizedSecurityEvent {
        timestamp_ns: event.timestamp_ns,
        pid: event.pid,
        tgid: event.tgid,
        kind: match event.kind {
            "exec" => EventKind::Exec,
            "network" => EventKind::Network,
            _ => EventKind::Other,
        },
        action: if event.action == "blocked" {
            EventAction::Blocked
        } else {
            EventAction::Observed
        },
        process_name: event.comm.clone(),
        remote_address: event.remote_address.clone(),
    }
}

#[derive(Clone, Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    ebpf_loaded: bool,
    sensor_backend: String,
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
    sensor: Arc<tokio::sync::Mutex<Box<dyn SensorProvider>>>,
    model: Arc<RwLock<Option<Arc<LoadedModel>>>>,
    model_path: PathBuf,
    denied_samples_path: PathBuf,
    event_sender: tokio::sync::mpsc::Sender<NormalizedSecurityEvent>,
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

            let normalized_events: Vec<_> = events.iter().map(normalize_telemetry).collect();
            let metrics = WindowMetrics::from_events(&normalized_events, cutoff);
            (metrics.as_model_input(), metrics.events_per_minute as usize)
        };

        let inference = match self.infer(features) {
            Ok(result) => result,
            Err(error) => {
                tracing::warn!(%error, "ONNX inference failed for eBPF telemetry");
                None
            }
        };
        if let Some(result) = &inference {
            event.anomaly_score = Some(result.score);
            event.model_version = Some(result.model_version.clone());
        }

        let model_anomaly = inference.as_ref().is_some_and(|result| result.anomalous);
        let explicitly_denied = event.action == "blocked";
        let rule_reason = automatic_rule_reason(explicitly_denied, model_anomaly, window_events);
        #[cfg(target_os = "windows")]
        if event.kind == "network" && rule_reason.is_some() {
            if let Some(ip) = event
                .remote_address
                .as_deref()
                .and_then(|address| address.parse::<std::net::Ipv4Addr>().ok())
            {
                match sensor::windows_etw::block_remote_ip(ip) {
                    Ok(()) => event.action = "blocked",
                    Err(error) => {
                        tracing::warn!(%error, %ip, "WFP could not block anomalous outbound destination");
                    }
                }
            }
        }
        if event.action == "blocked" {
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
            recorded.action = event.action;
            recorded.remote_address = event.remote_address;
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

    let (event_sender, mut event_receiver) = tokio::sync::mpsc::channel(8192);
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
        sensor: Arc::new(tokio::sync::Mutex::new(create_platform_sensor())),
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
            while let Some(event) = event_receiver.blocking_recv() {
                event_state.process_event(telemetry_from_normalized(event));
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

async fn health(
    State(state): State<AppState>,
) -> Result<Json<HealthResponse>, (StatusCode, String)> {
    let (event_count, blocked_events) = state.snapshot();
    let model_version = state
        .model_version()
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?;
    let sensor_health = state.sensor.lock().await.health();
    Ok(Json(HealthResponse {
        status: "ok",
        ebpf_loaded: sensor_health.sensor_loaded,
        sensor_backend: sensor_health.backend_name,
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

async fn run_sensor(state: AppState) -> anyhow::Result<()> {
    let mut sensor = state.sensor.lock().await;
    sensor.start(state.event_sender.clone()).await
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
        let (event_sender, _event_receiver) = tokio::sync::mpsc::channel(8);
        let state = AppState {
            telemetry: TelemetryState::default(),
            sessions: Cache::builder().max_capacity(10).build(),
            sensor: Arc::new(tokio::sync::Mutex::new(create_platform_sensor())),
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
            remote_address: None,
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
