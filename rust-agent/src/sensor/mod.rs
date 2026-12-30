use std::collections::HashSet;

use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Exec,
    Network,
    Other,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventAction {
    Observed,
    Blocked,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NormalizedSecurityEvent {
    pub timestamp_ns: u64,
    pub pid: u32,
    pub tgid: u32,
    pub kind: EventKind,
    pub action: EventAction,
    pub process_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_address: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct WindowMetrics {
    pub exec_count: u64,
    pub outbound_connections: u64,
    pub unique_processes: u64,
    pub denied_events: u64,
    pub events_per_minute: u64,
}

impl WindowMetrics {
    pub fn from_events<'a>(
        events: impl IntoIterator<Item = &'a NormalizedSecurityEvent>,
        cutoff_ns: u64,
    ) -> Self {
        let mut metrics = Self::default();
        let mut processes = HashSet::new();
        for event in events
            .into_iter()
            .filter(|event| event.timestamp_ns >= cutoff_ns)
        {
            metrics.events_per_minute += 1;
            match event.kind {
                EventKind::Exec => metrics.exec_count += 1,
                EventKind::Network => metrics.outbound_connections += 1,
                EventKind::Other => {}
            }
            if event.action == EventAction::Blocked {
                metrics.denied_events += 1;
            }
            processes.insert(event.process_name.as_str());
        }
        metrics.unique_processes = processes.len() as u64;
        metrics
    }

    pub fn as_model_input(&self) -> [f32; 5] {
        [
            self.exec_count as f32,
            self.outbound_connections as f32,
            self.unique_processes as f32,
            self.denied_events as f32,
            self.events_per_minute as f32,
        ]
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct SensorHealthStatus {
    pub backend_name: String,
    pub sensor_loaded: bool,
    pub lsm_enforcing: bool,
    pub status_message: String,
}

#[async_trait]
pub trait SensorProvider: Send + Sync {
    async fn start(&mut self, event_tx: mpsc::Sender<NormalizedSecurityEvent>) -> Result<()>;
    fn health(&self) -> SensorHealthStatus;
}

#[cfg(target_os = "linux")]
pub mod linux_ebpf;
#[cfg(target_os = "macos")]
pub mod macos_es;
#[cfg(target_os = "windows")]
pub mod windows_etw;

pub fn create_platform_sensor() -> Box<dyn SensorProvider + Send + Sync> {
    #[cfg(target_os = "linux")]
    {
        Box::new(linux_ebpf::LinuxEbpfSensor::default())
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos_es::MacOsEndpointSecuritySensor::default())
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(windows_etw::WindowsEtwSensor::default())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Box::new(UnsupportedSensor)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
struct UnsupportedSensor;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
#[async_trait]
impl SensorProvider for UnsupportedSensor {
    async fn start(&mut self, _event_tx: mpsc::Sender<NormalizedSecurityEvent>) -> Result<()> {
        Ok(())
    }

    fn health(&self) -> SensorHealthStatus {
        SensorHealthStatus {
            backend_name: "unsupported-platform".into(),
            sensor_loaded: false,
            lsm_enforcing: false,
            status_message: "No native sensor adapter is available for this platform".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_count_only_events_inside_the_60_second_window() {
        let events = vec![
            NormalizedSecurityEvent {
                timestamp_ns: 1,
                pid: 7,
                tgid: 7,
                kind: EventKind::Exec,
                action: EventAction::Observed,
                process_name: "/usr/bin/worker".into(),
                remote_address: None,
            },
            NormalizedSecurityEvent {
                timestamp_ns: 60,
                pid: 8,
                tgid: 8,
                kind: EventKind::Network,
                action: EventAction::Blocked,
                process_name: "/usr/bin/worker".into(),
                remote_address: None,
            },
        ];
        let metrics = WindowMetrics::from_events(&events, 60);
        assert_eq!(metrics.exec_count, 0);
        assert_eq!(metrics.outbound_connections, 1);
        assert_eq!(metrics.unique_processes, 1);
        assert_eq!(metrics.denied_events, 1);
        assert_eq!(metrics.events_per_minute, 1);
        assert_eq!(metrics.as_model_input(), [0.0, 1.0, 1.0, 1.0, 1.0]);
    }
}
