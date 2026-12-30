use std::{
    collections::HashSet,
    ffi::OsStr,
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    sync::{mpsc as std_mpsc, Arc, RwLock},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use async_trait::async_trait;
use endpoint_sec::{
    sys::{
        es_event_type_t, NewClientError, ES_AUTH_RESULT_ALLOW, ES_AUTH_RESULT_DENY,
        ES_EVENT_TYPE_AUTH_EXEC, ES_EVENT_TYPE_NOTIFY_EXEC,
    },
    Client, Event,
};
use tokio::sync::mpsc;

use super::{EventAction, EventKind, NormalizedSecurityEvent, SensorHealthStatus, SensorProvider};

pub struct MacOsEndpointSecuritySensor {
    health: Arc<RwLock<SensorHealthStatus>>,
}

impl Default for MacOsEndpointSecuritySensor {
    fn default() -> Self {
        Self {
            health: Arc::new(RwLock::new(SensorHealthStatus {
                backend_name: "macos-endpoint-security".into(),
                sensor_loaded: false,
                lsm_enforcing: false,
                status_message: "Endpoint Security client has not started".into(),
            })),
        }
    }
}

#[async_trait]
impl SensorProvider for MacOsEndpointSecuritySensor {
    async fn start(&mut self, event_tx: mpsc::Sender<NormalizedSecurityEvent>) -> Result<()> {
        let health = Arc::clone(&self.health);
        let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
        thread::Builder::new()
            .name("revivor-endpoint-security".into())
            .spawn(move || {
                let denied_paths = Arc::new(deny_exec_paths());
                let callback_tx = event_tx;
                let callback_paths = Arc::clone(&denied_paths);
                let client = Client::new(move |client, message| {
                    handle_message(client, &message, &callback_tx, &callback_paths);
                });
                let mut client = match client {
                    Ok(client) => client,
                    Err(error) => {
                        update_start_error(&health, error);
                        let _ = ready_tx.send(());
                        return;
                    }
                };
                let events: [es_event_type_t; 2] =
                    [ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_AUTH_EXEC];
                if let Err(error) = client.subscribe(&events) {
                    update_health(
                        &health,
                        false,
                        false,
                        format!("Endpoint Security subscription failed: {error}"),
                    );
                    let _ = ready_tx.send(());
                    return;
                }
                update_health(
                    &health,
                    true,
                    true,
                    format!(
                        "Endpoint Security is monitoring exec events; {} deny-list path(s) loaded",
                        denied_paths.len()
                    ),
                );
                let _ = ready_tx.send(());
                loop {
                    thread::sleep(Duration::from_secs(60));
                }
            })?;
        tokio::task::spawn_blocking(move || ready_rx.recv())
            .await
            .map_err(|error| anyhow::anyhow!("Endpoint Security startup worker failed: {error}"))?
            .map_err(|error| {
                anyhow::anyhow!("Endpoint Security startup status was lost: {error}")
            })?;
        Ok(())
    }

    fn health(&self) -> SensorHealthStatus {
        self.health
            .read()
            .map(|status| status.clone())
            .unwrap_or_else(|_| SensorHealthStatus {
                backend_name: "macos-endpoint-security".into(),
                sensor_loaded: false,
                lsm_enforcing: false,
                status_message: "Endpoint Security health state is unavailable".into(),
            })
    }
}

fn deny_exec_paths() -> HashSet<PathBuf> {
    std::env::var_os("REVIVOR_DENY_EXEC_PATHS")
        .map(|paths| std::env::split_paths(&paths).collect())
        .unwrap_or_default()
}

fn update_start_error(health: &RwLock<SensorHealthStatus>, error: NewClientError) {
    let guidance = match error {
        NewClientError::NotEntitled => {
            "Endpoint Security entitlement is missing; sign the app with com.apple.developer.endpoint-security.client"
        }
        NewClientError::NotPermitted => {
            "Endpoint Security permission was denied; grant Full Disk Access and approve the system extension"
        }
        NewClientError::NotPrivileged => "Endpoint Security requires root privileges",
        other => {
            tracing::warn!(%other, "Endpoint Security client creation failed");
            "Endpoint Security client creation failed"
        }
    };
    tracing::warn!(guidance, "running without Endpoint Security sensor");
    update_health(health, false, false, guidance.into());
}

fn update_health(
    health: &RwLock<SensorHealthStatus>,
    sensor_loaded: bool,
    lsm_enforcing: bool,
    status_message: String,
) {
    if let Ok(mut status) = health.write() {
        status.sensor_loaded = sensor_loaded;
        status.lsm_enforcing = lsm_enforcing;
        status.status_message = status_message;
    }
}

fn handle_message(
    client: &mut Client<'_>,
    message: &endpoint_sec::Message,
    event_tx: &mpsc::Sender<NormalizedSecurityEvent>,
    denied_paths: &HashSet<PathBuf>,
) {
    match message.event() {
        Some(Event::NotifyExec(exec)) => {
            let target = exec.target();
            let process_name = process_identity(target.executable().path(), target.signing_id());
            try_send_event(
                event_tx,
                normalized_exec(
                    unix_time_ns(),
                    target.audit_token().pid() as u32,
                    &process_name,
                    EventAction::Observed,
                ),
            );
        }
        Some(Event::AuthExec(exec)) => {
            let target = exec.target();
            let executable_path = PathBuf::from(target.executable().path());
            let should_deny = denied_paths.contains(&executable_path);
            let within_deadline = message
                .deadline()
                .is_ok_and(|deadline| Instant::now() < deadline);
            let response = if should_deny && within_deadline {
                ES_AUTH_RESULT_DENY
            } else {
                ES_AUTH_RESULT_ALLOW
            };
            if let Err(error) = client.respond_auth_result(message, response, false) {
                tracing::warn!(%error, "could not answer Endpoint Security exec authorization");
            } else if response == ES_AUTH_RESULT_DENY {
                let process_name =
                    process_identity(target.executable().path(), target.signing_id());
                try_send_event(
                    event_tx,
                    normalized_exec(
                        unix_time_ns(),
                        target.audit_token().pid() as u32,
                        &process_name,
                        EventAction::Blocked,
                    ),
                );
            }
        }
        _ => {}
    }
}

fn process_identity(path: &OsStr, signing_id: &OsStr) -> String {
    format!(
        "{}|{}",
        String::from_utf8_lossy(path.as_bytes()),
        String::from_utf8_lossy(signing_id.as_bytes())
    )
}

fn normalized_exec(
    timestamp_ns: u64,
    pid: u32,
    process_name: &str,
    action: EventAction,
) -> NormalizedSecurityEvent {
    NormalizedSecurityEvent {
        timestamp_ns,
        pid,
        tgid: pid,
        kind: EventKind::Exec,
        action,
        process_name: process_name.to_string(),
        remote_address: None,
    }
}

fn try_send_event(
    event_tx: &mpsc::Sender<NormalizedSecurityEvent>,
    event: NormalizedSecurityEvent,
) {
    if let Err(error) = event_tx.try_send(event) {
        tracing::warn!(%error, "Endpoint Security telemetry queue is full or closed; event dropped");
    }
}

fn unix_time_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sensor::WindowMetrics;

    #[test]
    fn endpoint_exec_payloads_match_model_window_features() {
        let observed = normalized_exec(
            1_000_000_000,
            71,
            "/Applications/Example.app/Contents/MacOS/example|com.example.app",
            EventAction::Observed,
        );
        let denied = normalized_exec(2_000_000_000, 72, "/tmp/untrusted|", EventAction::Blocked);
        let metrics = WindowMetrics::from_events([&observed, &denied], 0);
        assert_eq!(metrics.as_model_input(), [2.0, 0.0, 2.0, 1.0, 2.0]);
    }
}
