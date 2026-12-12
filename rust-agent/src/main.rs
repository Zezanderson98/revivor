use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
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
}

impl AppState {
    fn push_event(&self, event: TelemetryEvent) {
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
