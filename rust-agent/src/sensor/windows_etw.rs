use std::{
    net::Ipv4Addr,
    sync::{mpsc as std_mpsc, Arc, RwLock},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use ferrisetw::{parser::Parser, provider::Provider, trace::UserTrace};
use tokio::sync::mpsc;
use windows::{
    core::PCWSTR,
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::WindowsFilteringPlatform::{
            FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FWPM_CONDITION_IP_REMOTE_ADDRESS_V4,
            FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_SUBLAYER_UNIVERSAL, FWP_ACTION_BLOCK, FWP_CONDITION_VALUE0,
            FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
        },
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
};

use super::{EventAction, EventKind, NormalizedSecurityEvent, SensorHealthStatus, SensorProvider};

pub struct WindowsEtwSensor {
    health: Arc<RwLock<SensorHealthStatus>>,
}

impl Default for WindowsEtwSensor {
    fn default() -> Self {
        Self {
            health: Arc::new(RwLock::new(SensorHealthStatus {
                backend_name: "windows-etw-wfp".into(),
                sensor_loaded: false,
                lsm_enforcing: false,
                status_message: "ETW/WFP trace session has not started".into(),
            })),
        }
    }
}

#[async_trait]
impl SensorProvider for WindowsEtwSensor {
    async fn start(&mut self, event_tx: mpsc::Sender<NormalizedSecurityEvent>) -> Result<()> {
        let health = Arc::clone(&self.health);
        let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
        thread::Builder::new()
            .name("revivor-windows-etw".into())
            .spawn(move || {
                let wfp_available = wfp_engine_available();
                let process_tx = event_tx.clone();
                let process_provider = match Provider::by_name("Microsoft-Windows-Kernel-Process") {
                    Ok(provider) => provider
                        .add_callback(move |record, locator| {
                            if record.event_id() != 1 {
                                return;
                            }
                            let schema = match locator.event_schema(record) {
                                Ok(schema) => schema,
                                Err(_) => return,
                            };
                            let parser = Parser::create(record, &schema);
                            let process_name = parser
                                .try_parse::<String>("ImageName")
                                .or_else(|_| parser.try_parse::<String>("ProcessName"))
                                .unwrap_or_else(|_| "unknown-windows-process".to_string());
                            let event = normalized_windows_event(
                                unix_time_ns(),
                                record.process_id(),
                                process_name,
                                None,
                                EventKind::Exec,
                                EventAction::Observed,
                            );
                            if let Err(error) = process_tx.try_send(event) {
                                tracing::warn!(%error, "Windows ETW telemetry queue is full or closed");
                            }
                        })
                        .build(),
                    Err(error) => {
                        update_health(
                            &health,
                            false,
                            wfp_available,
                            format!("Microsoft-Windows-Kernel-Process provider unavailable: {error}"),
                        );
                        let _ = ready_tx.send(());
                        return;
                    }
                };

                let network_tx = event_tx.clone();
                let network_provider = match Provider::by_name("Microsoft-Windows-Kernel-Network") {
                    Ok(provider) => provider
                        .add_callback(move |record, locator| {
                            let schema = match locator.event_schema(record) {
                                Ok(schema) => schema,
                                Err(_) => return,
                            };
                            let parser = Parser::create(record, &schema);
                            let process_name = parser
                                .try_parse::<String>("ImageName")
                                .or_else(|_| parser.try_parse::<String>("ProcessName"))
                                .unwrap_or_else(|_| format!("pid-{}", record.process_id()));
                            let remote_address = parser
                                .try_parse::<String>("DestinationAddress")
                                .or_else(|_| parser.try_parse::<String>("RemoteAddress"))
                                .ok();
                            let event = normalized_windows_event(
                                unix_time_ns(),
                                record.process_id(),
                                process_name,
                                remote_address,
                                EventKind::Network,
                                EventAction::Observed,
                            );
                            if let Err(error) = network_tx.try_send(event) {
                                tracing::warn!(%error, "Windows network telemetry queue is full or closed");
                            }
                        })
                        .build(),
                    Err(error) => {
                        update_health(
                            &health,
                            false,
                            wfp_available,
                            format!("Microsoft-Windows-Kernel-Network provider unavailable: {error}"),
                        );
                        let _ = ready_tx.send(());
                        return;
                    }
                };

                let trace = match UserTrace::new()
                    .enable(process_provider)
                    .enable(network_provider)
                    .start_and_process()
                {
                    Ok(trace) => trace,
                    Err(error) => {
                        tracing::warn!(%error, "ETW trace session could not start; run Revivor as Administrator if native telemetry is required");
                        update_health(
                            &health,
                            false,
                            wfp_available,
                            format!("ETW trace unavailable (Administrator privileges may be required): {error}"),
                        );
                        let _ = ready_tx.send(());
                        return;
                    }
                };

                update_health(
                    &health,
                    true,
                    wfp_available,
                    if wfp_available {
                        "ETW process/network providers and WFP are available".to_string()
                    } else {
                        "ETW providers are available; WFP blocking requires Administrator privileges".to_string()
                    },
                );
                let _ = ready_tx.send(());
                loop {
                    thread::sleep(Duration::from_secs(60));
                    let _ = &trace;
                }
            })?;
        tokio::task::spawn_blocking(move || ready_rx.recv())
            .await
            .map_err(|error| anyhow!("Windows ETW startup worker failed: {error}"))?
            .map_err(|error| anyhow!("Windows ETW startup status was lost: {error}"))?;
        Ok(())
    }

    fn health(&self) -> SensorHealthStatus {
        self.health
            .read()
            .map(|status| status.clone())
            .unwrap_or_else(|_| SensorHealthStatus {
                backend_name: "windows-etw-wfp".into(),
                sensor_loaded: false,
                lsm_enforcing: false,
                status_message: "Windows sensor health state is unavailable".into(),
            })
    }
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

pub fn block_remote_ip(ip: Ipv4Addr) -> Result<()> {
    apply_wfp_block_rule(ip)
}

pub fn apply_wfp_block_rule(ip: Ipv4Addr) -> Result<()> {
    unsafe {
        let mut engine = HANDLE::default();
        let result = FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine);
        if result != 0 {
            return Err(anyhow!(
                "WFP engine open failed with Win32 error {result}; Administrator privileges are required"
            ));
        }

        let mut address_mask = FWP_V4_ADDR_AND_MASK {
            addr: u32::from(ip),
            mask: u32::MAX,
        };
        let condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS_V4,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: &mut address_mask,
                },
            },
        };
        let filter_key = windows::core::GUID::from_u128(0xa3b0e8db_4f7e_4fcb_9c0a_80ff7cfbc1db);
        let filter = FWPM_FILTER0 {
            filterKey: filter_key,
            displayData: Default::default(),
            flags: Default::default(),
            providerKey: std::ptr::null_mut(),
            providerData: Default::default(),
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey: FWPM_SUBLAYER_UNIVERSAL,
            weight: Default::default(),
            numFilterConditions: 1,
            filterCondition: &condition as *const _ as *mut _,
            action: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                Anonymous: Default::default(),
            },
            Anonymous: Default::default(),
            reserved: std::ptr::null_mut(),
            filterId: 0,
            effectiveWeight: Default::default(),
        };

        let result = FwpmFilterAdd0(engine, &filter, None, None);
        let close_result = FwpmEngineClose0(engine);
        if result != 0 {
            return Err(anyhow!("WFP filter add failed with Win32 error {result}"));
        }
        if close_result != 0 {
            tracing::warn!(error = close_result, "WFP engine close returned an error");
        }
        tracing::warn!(%ip, "installed WFP outbound block rule");
        Ok(())
    }
}

fn wfp_engine_available() -> bool {
    unsafe {
        let mut engine = HANDLE::default();
        let result = FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine);
        if result == 0 {
            let close_result = FwpmEngineClose0(engine);
            if close_result != 0 {
                tracing::warn!(error = close_result, "WFP engine close returned an error");
            }
            true
        } else {
            tracing::warn!(
                error = result,
                "WFP unavailable; launch Revivor with Administrator privileges for outbound blocking"
            );
            false
        }
    }
}

fn normalized_windows_event(
    timestamp_ns: u64,
    pid: u32,
    process_name: String,
    remote_address: Option<String>,
    kind: EventKind,
    action: EventAction,
) -> NormalizedSecurityEvent {
    NormalizedSecurityEvent {
        timestamp_ns,
        pid,
        tgid: pid,
        kind,
        action,
        process_name,
        remote_address,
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
    fn windows_process_and_network_payloads_match_model_window_features() {
        let process = normalized_windows_event(
            1_000_000_000,
            123,
            "C:\\Windows\\System32\\example.exe".to_string(),
            None,
            EventKind::Exec,
            EventAction::Observed,
        );
        let network = normalized_windows_event(
            2_000_000_000,
            123,
            "C:\\Windows\\System32\\example.exe".to_string(),
            Some("203.0.113.10".to_string()),
            EventKind::Network,
            EventAction::Observed,
        );
        let metrics = WindowMetrics::from_events([&process, &network], 0);
        assert_eq!(metrics.as_model_input(), [1.0, 1.0, 1.0, 0.0, 2.0]);
        assert_eq!(network.remote_address.as_deref(), Some("203.0.113.10"));
    }
}
