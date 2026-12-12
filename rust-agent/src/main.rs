use std::{
    collections::{HashSet, VecDeque},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Json},
    routing::get,
    Router,
};
use libbpf_rs::{MapCore, ObjectBuilder, RingBufferBuilder};
use moka::future::Cache;
use serde::{Deserialize, Serialize};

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
}

#[derive(Clone, Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    ebpf_loaded: bool,
    model_loaded: bool,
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
    model_loaded: Arc<std::sync::atomic::AtomicBool>,
    proxy_rules: Arc<RwLock<ProxyRulesSnapshot>>,
}

impl AppState {
    fn push_event(&self, event: TelemetryEvent) {
        if event.action == "blocked" {
            match self.install_auto_quarantine_rule() {
                Ok(true) => tracing::warn!(
                    pid = event.pid,
                    tgid = event.tgid,
                    comm = %event.comm,
                    "installed automatic quarantine rule after explicit LSM denial"
                ),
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
        events.push_back(event);
        if events.len() > 1000 {
            events.pop_front();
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
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let ebpf_loaded = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let model_loaded = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let state = AppState {
        telemetry: TelemetryState::default(),
        sessions: Cache::builder()
            .max_capacity(10_000)
            .time_to_idle(Duration::from_secs(15 * 60))
            .build(),
        ebpf_loaded,
        model_loaded,
        proxy_rules: Arc::new(RwLock::new(ProxyRulesSnapshot::default())),
    };

    let app_state = state.clone();
    tokio::spawn(async move {
        if let Err(error) = run_sensor(app_state).await {
            tracing::warn!(%error, "eBPF sensor unavailable");
        }
    });

    let model_state = state.clone();
    tokio::spawn(async move {
        if let Err(error) = probe_model(model_state).await {
            tracing::warn!(%error, "ONNX model is not currently loaded");
        }
    });

    let app = Router::new()
        .route("/health", get(health))
        .route("/api/events", get(events))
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

async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    let (event_count, blocked_events) = state.snapshot();
    Json(HealthResponse {
        status: "ok",
        ebpf_loaded: state.ebpf_loaded.load(std::sync::atomic::Ordering::Relaxed),
        model_loaded: state
            .model_loaded
            .load(std::sync::atomic::Ordering::Relaxed),
        event_count,
        blocked_events,
    })
}

async fn events(State(state): State<AppState>) -> Json<Vec<TelemetryEvent>> {
    let events = state
        .telemetry
        .events
        .lock()
        .expect("telemetry lock poisoned");
    Json(events.iter().cloned().collect())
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
                callback_state.push_event(TelemetryEvent {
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
                });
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

async fn probe_model(state: AppState) -> Result<(), Box<dyn std::error::Error>> {
    let model_paths = ["../lab_validated_model.onnx", "../ml-pipeline/model.onnx"];
    for path in model_paths {
        let path = std::path::Path::new(path);
        if path.is_file() {
            let _session = ort::session::Session::builder()?.commit_from_file(path)?;
            state
                .model_loaded
                .store(true, std::sync::atomic::Ordering::Relaxed);
            tracing::info!(path = %path.display(), "loaded ONNX model");
            return Ok(());
        }
    }
    Err("no ONNX model found".into())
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
    fn only_explicit_denials_install_one_auto_quarantine_rule() {
        let state = AppState {
            telemetry: TelemetryState::default(),
            sessions: Cache::builder().max_capacity(10).build(),
            ebpf_loaded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            model_loaded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            proxy_rules: Arc::new(RwLock::new(ProxyRulesSnapshot::default())),
        };
        let event = |action| TelemetryEvent {
            timestamp_ns: 1,
            pid: 7,
            tgid: 7,
            kind: "exec",
            action,
            comm: "worker".to_string(),
        };

        state.push_event(event("observed"));
        assert!(state
            .proxy_rules
            .read()
            .expect("proxy rule state")
            .rules
            .is_empty());

        state.push_event(event("blocked"));
        state.push_event(event("blocked"));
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
    }
}
