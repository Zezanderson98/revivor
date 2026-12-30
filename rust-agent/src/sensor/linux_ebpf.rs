use std::{
    fs,
    path::PathBuf,
    sync::{mpsc as std_mpsc, Arc, RwLock},
    thread,
    time::Duration,
};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use libbpf_rs::{MapCore, ObjectBuilder, RingBufferBuilder};
use tokio::sync::mpsc;

use super::{EventAction, EventKind, NormalizedSecurityEvent, SensorHealthStatus, SensorProvider};

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KernelEvent {
    timestamp_ns: u64,
    pid: u32,
    tgid: u32,
    kind: u32,
    action: u32,
    comm: [u8; 16],
}

pub struct LinuxEbpfSensor {
    health: Arc<RwLock<SensorHealthStatus>>,
}

impl Default for LinuxEbpfSensor {
    fn default() -> Self {
        Self {
            health: Arc::new(RwLock::new(SensorHealthStatus {
                backend_name: "linux-ebpf-lsm".into(),
                sensor_loaded: false,
                lsm_enforcing: false,
                status_message: "eBPF sensor has not started".into(),
            })),
        }
    }
}

#[async_trait]
impl SensorProvider for LinuxEbpfSensor {
    async fn start(&mut self, event_tx: mpsc::Sender<NormalizedSecurityEvent>) -> Result<()> {
        let health = Arc::clone(&self.health);
        let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
        thread::Builder::new()
            .name("revivor-linux-ebpf".into())
            .spawn(move || {
                if let Err(error) = run_sensor(event_tx, Arc::clone(&health), ready_tx) {
                    if let Ok(mut status) = health.write() {
                        status.sensor_loaded = false;
                        status.lsm_enforcing = false;
                        status.status_message = error.to_string();
                    }
                    tracing::warn!(%error, "Linux eBPF sensor stopped");
                }
            })?;
        if let Err(error) = ready_rx.recv() {
            tracing::warn!(%error, "Linux eBPF sensor did not report startup status");
        }
        Ok(())
    }

    fn health(&self) -> SensorHealthStatus {
        self.health
            .read()
            .map(|status| status.clone())
            .unwrap_or_else(|_| SensorHealthStatus {
                backend_name: "linux-ebpf-lsm".into(),
                sensor_loaded: false,
                lsm_enforcing: false,
                status_message: "sensor health state is unavailable".into(),
            })
    }
}

fn run_sensor(
    event_tx: mpsc::Sender<NormalizedSecurityEvent>,
    health: Arc<RwLock<SensorHealthStatus>>,
    ready_tx: std_mpsc::SyncSender<()>,
) -> Result<()> {
    let mut readiness = StartupSignal(Some(ready_tx));
    if let Err(error) = ensure_kernel_filesystems() {
        if let Ok(mut status) = health.write() {
            status.status_message = format!("eBPF sensor unavailable: {error}");
        }
        return Err(error);
    }

    let object_bytes = include_bytes!(env!("REVIVOR_BPF_OBJECT"));
    if object_bytes.is_empty() {
        let error = anyhow!("eBPF object is empty");
        if let Ok(mut status) = health.write() {
            status.status_message = error.to_string();
        }
        return Err(error);
    }
    let open_object = ObjectBuilder::default()
        .open_memory(object_bytes)
        .map_err(|error| anyhow!("could not open eBPF object: {error}"))?;
    let object = open_object
        .load()
        .map_err(|error| anyhow!("could not load eBPF object: {error}"))?;
    let mut attachment_links = Vec::new();
    for program in object.progs_mut() {
        let program_name = program.name().to_string_lossy();
        let link = program
            .attach()
            .map_err(|error| anyhow!("could not attach {program_name}: {error}"))?;
        attachment_links.push(link);
        tracing::info!(program = %program_name, "attached eBPF program");
    }

    let events_map = object
        .maps()
        .find(|map| map.name().to_string_lossy() == "events")
        .ok_or_else(|| anyhow!("events ring buffer map not found"))?;
    let mut ring_builder = RingBufferBuilder::new();
    ring_builder
        .add(&events_map, move |data| {
            if data.len() < std::mem::size_of::<KernelEvent>() {
                return 0;
            }
            let event = unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<KernelEvent>()) };
            let length = event
                .comm
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(event.comm.len());
            let process_name = String::from_utf8_lossy(&event.comm[..length]).into_owned();
            let normalized = NormalizedSecurityEvent {
                timestamp_ns: event.timestamp_ns,
                pid: event.pid,
                tgid: event.tgid,
                kind: match event.kind {
                    1 => EventKind::Exec,
                    2 => EventKind::Network,
                    _ => EventKind::Other,
                },
                action: match event.action {
                    1 => EventAction::Blocked,
                    _ => EventAction::Observed,
                },
                process_name,
                remote_address: None,
            };
            if let Err(error) = event_tx.blocking_send(normalized) {
                tracing::warn!(%error, "telemetry receiver stopped; eBPF event dropped");
            }
            0
        })
        .map_err(|error| anyhow!("could not register ring buffer: {error}"))?;
    let ring = ring_builder
        .build()
        .map_err(|error| anyhow!("could not build ring buffer: {error}"))?;
    if let Ok(mut status) = health.write() {
        status.sensor_loaded = true;
        status.lsm_enforcing = true;
        status.status_message = "eBPF programs attached and ring buffer polling".into();
    }
    readiness.signal();
    tracing::debug!(
        attached_links = attachment_links.len(),
        "retaining eBPF links"
    );
    loop {
        ring.poll(Duration::from_millis(100))
            .map_err(|error| anyhow!("ring buffer poll failed: {error}"))?;
    }
}

struct StartupSignal(Option<std_mpsc::SyncSender<()>>);

impl StartupSignal {
    fn signal(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}

impl Drop for StartupSignal {
    fn drop(&mut self) {
        self.signal();
    }
}

fn ensure_kernel_filesystems() -> Result<()> {
    let tracefs = "/sys/kernel/tracing";
    let securityfs = "/sys/kernel/security";
    if !PathBuf::from(tracefs).join("events/syscalls").is_dir() {
        mount_kernel_filesystem("tracefs", tracefs)?;
    }
    if !PathBuf::from(tracefs).join("events/syscalls").is_dir() {
        return Err(anyhow!(
            "syscall tracepoints are unavailable at {tracefs}/events/syscalls"
        ));
    }
    if !is_mountpoint(securityfs)? {
        mount_kernel_filesystem("securityfs", securityfs)?;
    }
    Ok(())
}

fn is_mountpoint(path: &str) -> Result<bool> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    Ok(mountinfo
        .lines()
        .filter_map(|line| line.split_whitespace().nth(4))
        .any(|mountpoint| mountpoint == path))
}

fn mount_kernel_filesystem(filesystem: &str, target: &str) -> Result<()> {
    fs::create_dir_all(target)?;
    let output = std::process::Command::new("mount")
        .args(["-t", filesystem, filesystem, target])
        .output()?;
    if !output.status.success() {
        return Err(anyhow!(
            "could not mount {filesystem} at {target}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    tracing::info!(filesystem, target, "mounted kernel filesystem");
    Ok(())
}
