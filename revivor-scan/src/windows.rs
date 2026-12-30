use std::path::Path;

use winreg::{
    enums::{HKEY_LOCAL_MACHINE, KEY_READ},
    RegKey,
};

use crate::{make_finding, AdvisoryStore, Finding, ScanError};

pub(super) fn collect(_root: &Path, store: &AdvisoryStore) -> Result<Vec<Finding>, ScanError> {
    let mut findings = Vec::new();
    scan_uninstall_registry(store, &mut findings);
    scan_defender(&mut findings);
    scan_smbv1(&mut findings);
    scan_rdp_nla(&mut findings);
    Ok(findings)
}

fn scan_uninstall_registry(store: &AdvisoryStore, findings: &mut Vec<Finding>) {
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    for subkey in [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ] {
        let Ok(uninstall) = machine.open_subkey_with_flags(subkey, KEY_READ) else {
            continue;
        };
        for name in uninstall.enum_keys().flatten() {
            let Ok(program) = uninstall.open_subkey_with_flags(&name, KEY_READ) else {
                continue;
            };
            let (Ok(display_name), Ok(version)) = (
                program.get_value::<String, _>("DisplayName"),
                program.get_value::<String, _>("DisplayVersion"),
            ) else {
                continue;
            };
            let Ok(advisories) = store.match_package(&display_name, &version) else {
                continue;
            };
            for advisory in advisories {
                let score = advisory.cvss;
                let severity = match score.unwrap_or(5.0) {
                    value if value >= 9.0 => "critical",
                    value if value >= 7.0 => "high",
                    value if value >= 4.0 => "medium",
                    _ => "low",
                };
                findings.push(make_finding(
                    &advisory.id,
                    severity,
                    "Installed Windows software matches a local advisory",
                    &format!("{display_name} {version}: {}", advisory.summary),
                    &format!("The computer has {display_name} installed, and a local safety notice applies to this software version."),
                    "Out-of-date software can leave a known way for attackers to get in.",
                    &match advisory.fixed_version {
                        Some(fixed) => format!("Test and install a vendor-supported version {fixed} or later."),
                        None => "Check the trusted software vendor and OSV advisory before updating.".to_string(),
                    },
                    "dependency",
                    None,
                    Some(&display_name),
                    advisory.id.starts_with("CVE-").then_some(advisory.id.as_str()),
                    score,
                    false,
                    None,
                    false,
                    vec![format!("Registry uninstall entry: {subkey}\\{name}")],
                ));
            }
        }
    }
}

fn scan_defender(findings: &mut Vec<Finding>) {
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let path = r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection";
    let disabled = machine
        .open_subkey_with_flags(path, KEY_READ)
        .and_then(|key| key.get_value::<u32, _>("DisableRealtimeMonitoring"))
        .unwrap_or(0)
        == 1;
    if disabled {
        findings.push(make_finding(
            "REV-WIN-DEFENDER-OFF",
            "high",
            "Windows Defender real-time monitoring is disabled",
            "The local Defender setting says real-time protection is turned off.",
            "The computer's built-in guard is switched off, so it may not notice some harmful files quickly.",
            "Security protection that is disabled can leave suspicious activity unnoticed.",
            "Confirm this was not intentionally disabled by an approved security product, then restore managed real-time protection.",
            "access",
            None,
            None,
            None,
            None,
            false,
            None,
            false,
            vec![format!(r"HKLM\{path}\DisableRealtimeMonitoring=1")],
        ));
    }
}

fn scan_smbv1(findings: &mut Vec<Finding>) {
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let path = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
    let enabled = machine
        .open_subkey_with_flags(path, KEY_READ)
        .and_then(|key| key.get_value::<u32, _>("SMB1"))
        .unwrap_or(0)
        == 1;
    if enabled {
        findings.push(make_finding(
            "REV-WIN-SMBV1",
            "high",
            "Legacy SMBv1 file sharing is enabled",
            "The Windows file-sharing setting indicates that the older SMBv1 protocol is enabled.",
            "The computer is using an old file-sharing language that has known safety problems.",
            "Older network protocols can give attackers known routes into computers and shared files.",
            "Disable SMBv1 after checking that no required legacy device depends on it.",
            "transport",
            None,
            None,
            None,
            None,
            false,
            None,
            false,
            vec![format!(r"HKLM\{path}\SMB1=1")],
        ));
    }
}

fn scan_rdp_nla(findings: &mut Vec<Finding>) {
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let path = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
    let enabled = machine
        .open_subkey_with_flags(path, KEY_READ)
        .and_then(|key| key.get_value::<u32, _>("UserAuthentication"))
        .unwrap_or(0)
        == 1;
    if !enabled {
        findings.push(make_finding(
            "REV-WIN-RDP-NLA",
            "medium",
            "Remote Desktop Network Level Authentication is not confirmed",
            "The RDP setting is missing or indicates Network Level Authentication is off.",
            "The remote sign-in door may let a visitor reach the sign-in screen before proving who they are.",
            "Early sign-in checks reduce exposure to unwanted remote connections.",
            "Enable Network Level Authentication if supported by every approved Remote Desktop client.",
            "access",
            None,
            None,
            None,
            None,
            false,
            None,
            false,
            vec![format!(r"HKLM\{path}\UserAuthentication={}", u8::from(enabled))],
        ));
    }
}
